package store

import (
	"database/sql"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/shxxyz/agent-switchboard/internal/model"
	"github.com/shxxyz/agent-switchboard/internal/pqc"
	"github.com/shxxyz/agent-switchboard/internal/protocol"
	"github.com/shxxyz/agent-switchboard/internal/webhook"
)

const (
	maxAuditEvents = 500
	stateFileName  = "state.json"
	logDirName     = "messages"
	blobsDirName   = "blobs"
	stateSchema    = 5

	// DefaultMaxConversationBytes is the per-conversation storage ceiling (256 MiB).
	DefaultMaxConversationBytes = 256 * 1024 * 1024
	// MaxAttachmentBytes caps a single encrypted binary attachment.
	MaxAttachmentBytes = protocol.MaxAttachmentBytes
	// DefaultHistoryLimit is the default page size for history queries.
	DefaultHistoryLimit = 10
	// MaxHistoryLimit hard-caps history page size to keep agent context bounded.
	MaxHistoryLimit = 50
)

var (
	ErrNotFound          = errors.New("not found")
	ErrAlreadyExists     = errors.New("already exists")
	ErrInvalidToken      = errors.New("invalid or expired token")
	ErrTokenAlreadyBound = errors.New("token already bound to an account")
	ErrIDImmutable       = errors.New("id cannot be changed after registration")
	ErrForbidden         = errors.New("forbidden")
	ErrInvalidArgument   = errors.New("invalid argument")
	ErrRecipientKeys     = errors.New("recipient key set does not match the conversation")
	ErrMessageReplay     = errors.New("signed envelope was already accepted")
	ErrSignatureInvalid  = errors.New("signature verification failed")

	// validIDRe enforces the lowercase slug identity format used everywhere.
	validIDRe = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{1,62}$`)
	// validAttachmentIDRe accepts opaque attachment identifiers.
	validAttachmentIDRe = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{1,95}$`)
)

func validAttachmentID(id string) bool { return validAttachmentIDRe.MatchString(id) }

// persistedState holds the live metadata and decodes snapshots from older releases.
type persistedState struct {
	Webhook            webhook.Config                      `json:"webhook"`
	SchemaVersion      int                                 `json:"schema_version"`
	NextSeq            int64                               `json:"next_seq"`
	AdminPasswordHash  string                              `json:"admin_password_hash,omitempty"`
	AdminPasswordSalt  string                              `json:"admin_password_salt,omitempty"`
	SecurityConfig     model.SecurityConfig                `json:"security_config"`
	RegistrationTokens map[string]*model.RegistrationToken `json:"registration_tokens"`
	Agents             map[string]*model.Agent             `json:"agents"`
	Conversations      map[string]*model.Conversation      `json:"conversations"`
	Attachments        map[string]*model.AttachmentRecord  `json:"attachments"`
	IPBans             map[string]*model.IPBan             `json:"ip_bans"`
	AuditEvents        []model.AuditEvent                  `json:"audit_events"`

	// LegacyMessages is populated only while importing schema <= 2 files.
	LegacyMessages []*model.Message `json:"messages,omitempty"`
}

// Store is the thread-safe persistence layer.
type Store struct {
	mu                   sync.RWMutex
	db                   *sql.DB
	dirty                recordChanges
	pendingWebhooks      []webhook.Notification
	discardWebhooks      bool
	blobsDir             string
	maxConversationBytes int64
	state                persistedState

	agentByToken map[string]string // token hash -> id
	regByToken   map[string]string // token hash -> token_id
	indexes      map[string]*conversationIndex
	msgLoc       map[string]msgLoc // sender|client_message_id -> location

	onBanChange func()
	onCfgChange func(model.SecurityConfig)
}

func (s *Store) normaliseLocked() {
	if s.state.RegistrationTokens == nil {
		s.state.RegistrationTokens = make(map[string]*model.RegistrationToken)
	}
	if s.state.Agents == nil {
		s.state.Agents = make(map[string]*model.Agent)
	}
	if s.state.Conversations == nil {
		s.state.Conversations = make(map[string]*model.Conversation)
	}
	if s.state.Attachments == nil {
		s.state.Attachments = make(map[string]*model.AttachmentRecord)
	}
	if s.state.IPBans == nil {
		s.state.IPBans = make(map[string]*model.IPBan)
	}
	if s.state.AuditEvents == nil {
		s.state.AuditEvents = []model.AuditEvent{}
	}
	if s.state.SecurityConfig.RequestsPerSecond <= 0 {
		s.state.SecurityConfig = model.DefaultSecurityConfig()
	}
	if s.state.SecurityConfig.MCPAuthMode == "" {
		s.state.SecurityConfig.MCPAuthMode = "token_in_header_or_tool"
	}
	if s.state.NextSeq < 0 {
		s.state.NextSeq = 0
	}
	s.state.SchemaVersion = stateSchema

	for _, c := range s.state.Conversations {
		if c.MaxStorageBytes <= 0 {
			c.MaxStorageBytes = s.maxConversationBytes
		}
		if c.ReadCursors == nil {
			c.ReadCursors = map[string]int64{}
		}
	}
	for _, ag := range s.state.Agents {
		if ag.TokenHash != "" {
			s.agentByToken[ag.TokenHash] = ag.ID
		}
	}
	for id, tok := range s.state.RegistrationTokens {
		if tok.TokenHash != "" {
			s.regByToken[tok.TokenHash] = id
		}
	}
}

// SetSecurityCallbacks wires change notifications used by the rate-limit guard.
func (s *Store) SetSecurityCallbacks(onBanChange func(), onCfgChange func(model.SecurityConfig)) {
	s.mu.Lock()
	s.onBanChange = onBanChange
	s.onCfgChange = onCfgChange
	s.mu.Unlock()
}

// SetMaxConversationBytes changes the per-conversation ceiling for existing and future conversations.
func (s *Store) SetMaxConversationBytes(limit int64) {
	if limit <= 0 {
		return
	}
	s.mu.Lock()
	s.maxConversationBytes = limit
	for _, c := range s.state.Conversations {
		c.MaxStorageBytes = limit
		s.changed("conversation", c.ID, c)
	}
	s.mu.Unlock()
}

// --- Admin credentials ---

func (s *Store) GetAdminPasswordHash() (hash, salt string) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.state.AdminPasswordHash, s.state.AdminPasswordSalt
}

func (s *Store) SetAdminPasswordHash(hash, salt string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.state.AdminPasswordHash = hash
	s.state.AdminPasswordSalt = salt
	s.changed("setting", "admin", adminCredentials{hash, salt})
	return s.saveLocked()
}

// --- Security config & IP blacklist ---

func (s *Store) GetSecurityConfig() model.SecurityConfig {
	s.mu.RLock()
	defer s.mu.RUnlock()
	cfg := s.state.SecurityConfig
	cfg.TrustedProxies = append([]string(nil), cfg.TrustedProxies...)
	cfg.Allowlist = append([]string(nil), cfg.Allowlist...)
	return cfg
}

func (s *Store) UpdateSecurityConfig(cfg model.SecurityConfig) error {
	if cfg.RequestsPerSecond <= 0 {
		return fmt.Errorf("%w: requests_per_second must be > 0", ErrInvalidArgument)
	}
	if cfg.Burst <= 0 {
		return fmt.Errorf("%w: burst must be > 0", ErrInvalidArgument)
	}
	if cfg.AutoBan429Threshold < 1 {
		cfg.AutoBan429Threshold = 1
	}
	if cfg.AutoBanWindowSeconds < 5 {
		cfg.AutoBanWindowSeconds = 5
	}
	if cfg.AutoBanDurationSeconds < 0 {
		cfg.AutoBanDurationSeconds = 0
	}
	if cfg.MCPAuthMode != "token_in_header_or_tool" && cfg.MCPAuthMode != "strict_header" {
		return fmt.Errorf("%w: mcp_auth_mode must be 'token_in_header_or_tool' or 'strict_header'", ErrInvalidArgument)
	}

	s.mu.Lock()
	s.state.SecurityConfig = cfg
	s.changed("setting", "security", cfg)
	err := s.saveLocked()
	cb := s.onCfgChange
	s.mu.Unlock()
	if err == nil && cb != nil {
		cb(cfg)
	}
	return err
}

func (s *Store) ListIPBans() []model.IPBan {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]model.IPBan, 0, len(s.state.IPBans))
	for _, b := range s.state.IPBans {
		out = append(out, *b)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
	return out
}

func (s *Store) UpsertIPBan(target, reason, source string, expiresAt *time.Time) (*model.IPBan, error) {
	target = strings.TrimSpace(target)
	if target == "" {
		return nil, fmt.Errorf("%w: target IP/CIDR is required", ErrInvalidArgument)
	}
	if source == "" {
		source = "manual"
	}
	now := time.Now().UTC()

	s.mu.Lock()
	var existing *model.IPBan
	for _, b := range s.state.IPBans {
		if b.Target == target {
			existing = b
			break
		}
	}
	var result model.IPBan
	if existing != nil {
		existing.Reason = reason
		existing.Source = source
		existing.ExpiresAt = expiresAt
		result = *existing
	} else {
		ban := &model.IPBan{
			ID:        randomID("ban_"),
			Target:    target,
			Reason:    reason,
			Source:    source,
			CreatedAt: now,
			ExpiresAt: expiresAt,
		}
		s.state.IPBans[ban.ID] = ban
		result = *ban
	}
	s.changed("ban", result.ID, s.state.IPBans[result.ID])
	s.appendAuditLocked("ip_banned", target, source, reason)
	err := s.saveLocked()
	cb := s.onBanChange
	s.mu.Unlock()
	if err == nil && cb != nil {
		cb()
	}
	return &result, err
}

func (s *Store) UpdateIPBan(id, target, reason string, expiresAt *time.Time) (*model.IPBan, error) {
	s.mu.Lock()
	ban, ok := s.state.IPBans[id]
	if !ok {
		s.mu.Unlock()
		return nil, ErrNotFound
	}
	if target != "" {
		ban.Target = strings.TrimSpace(target)
	}
	ban.Reason = reason
	ban.ExpiresAt = expiresAt
	s.changed("ban", id, ban)
	res := *ban
	err := s.saveLocked()
	cb := s.onBanChange
	s.mu.Unlock()
	if err == nil && cb != nil {
		cb()
	}
	return &res, err
}

func (s *Store) DeleteIPBan(id string) error {
	s.mu.Lock()
	ban, ok := s.state.IPBans[id]
	if !ok {
		s.mu.Unlock()
		return ErrNotFound
	}
	target := ban.Target
	delete(s.state.IPBans, id)
	s.changed("ban", id, nil)
	s.appendAuditLocked("ip_unbanned", target, "admin", "Removed from IP blacklist")
	err := s.saveLocked()
	cb := s.onBanChange
	s.mu.Unlock()
	if err == nil && cb != nil {
		cb()
	}
	return err
}

func (s *Store) IncrementBanHit(banID string) {
	s.mu.Lock()
	if b, ok := s.state.IPBans[banID]; ok {
		b.BlockedHits++
		s.changed("ban", banID, b)
	}
	s.mu.Unlock()
}

// --- Audit log ---

func (s *Store) RecordAudit(evType, clientIP, actor, detail string) {
	s.mu.Lock()
	s.appendAuditLocked(evType, clientIP, actor, detail)
	s.mu.Unlock()
}

func (s *Store) appendAuditLocked(evType, clientIP, actor, detail string) {
	event := model.AuditEvent{
		ID:        randomID("evt_"),
		Timestamp: time.Now().UTC(),
		Type:      evType,
		ClientIP:  clientIP,
		Actor:     actor,
		Detail:    detail,
	}
	s.state.AuditEvents = append(s.state.AuditEvents, event)
	s.changed("audit", event.ID, event)
	if n := len(s.state.AuditEvents); n > maxAuditEvents {
		for _, old := range s.state.AuditEvents[:n-maxAuditEvents] {
			key := recordKey{"audit", old.ID}
			if _, queued := s.dirty[key]; queued {
				delete(s.dirty, key)
			} else {
				s.changed("audit", old.ID, nil)
			}
		}
		s.state.AuditEvents = s.state.AuditEvents[n-maxAuditEvents:]
	}
}

func (s *Store) ListAuditEvents(limit int) []model.AuditEvent {
	s.mu.RLock()
	defer s.mu.RUnlock()
	n := len(s.state.AuditEvents)
	if limit <= 0 || limit > n {
		limit = n
	}
	out := make([]model.AuditEvent, 0, limit)
	for i := n - 1; i >= n-limit; i-- {
		out = append(out, s.state.AuditEvents[i])
	}
	return out
}

// --- shared helpers ---

// HashToken returns the SHA-256 hex digest of a secret token.
func HashToken(raw string) string {
	sum := sha256Sum([]byte(raw))
	return hexEncode(sum)
}

// RandomToken returns a prefixed cryptographically random hex token.
func RandomToken(prefix string, numBytes int) string {
	return protocol.RandomToken(prefix, numBytes)
}

func randomID(prefix string) string { return RandomToken(prefix, 8) }

func containsString(slice []string, target string) bool {
	for _, v := range slice {
		if v == target {
			return true
		}
	}
	return false
}

func equalStringSlices(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func cloneAgent(a *model.Agent) *model.Agent {
	cp := *a
	cp.Capabilities = append([]string(nil), a.Capabilities...)
	cp.PublicKeys = append([]model.PublicKeyRecord(nil), a.PublicKeys...)
	return &cp
}

func cloneConversation(c *model.Conversation) *model.Conversation {
	cp := *c
	cp.Participants = append([]string(nil), c.Participants...)
	cp.ReadCursors = make(map[string]int64, len(c.ReadCursors))
	for k, v := range c.ReadCursors {
		cp.ReadCursors[k] = v
	}
	return &cp
}

func cloneMessage(m *model.Message) *model.Message {
	cp := *m
	cp.Envelope.WrappedKeys = append([]pqc.WrappedKey(nil), m.Envelope.WrappedKeys...)
	if len(m.Envelope.Attachments) > 0 {
		cp.Envelope.Attachments = append([]pqc.AttachmentRef(nil), m.Envelope.Attachments...)
	}
	if m.Metadata != nil {
		cp.Metadata = make(map[string]string, len(m.Metadata))
		for k, v := range m.Metadata {
			cp.Metadata[k] = v
		}
	}
	return &cp
}
