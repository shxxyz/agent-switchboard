package store

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/shxxyz/agent-switchboard/internal/model"
	"github.com/shxxyz/agent-switchboard/internal/pqc"
)

const (
	maxAuditEvents = 500
	stateFileName  = "state.json"
	logDirName     = "messages"
	blobsDirName   = "blobs"
	stateSchema    = 3

	// DefaultMaxConversationBytes is the per-conversation storage ceiling (256 MiB).
	DefaultMaxConversationBytes = 256 * 1024 * 1024
	// MaxAttachmentBytes caps a single encrypted binary attachment.
	MaxAttachmentBytes = 64 * 1024 * 1024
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
	ErrSignatureInvalid  = errors.New("signature verification failed")

	// validIDRe enforces the lowercase slug identity format used everywhere.
	validIDRe = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{1,62}$`)
	// validAttachmentIDRe accepts opaque attachment identifiers.
	validAttachmentIDRe = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{1,95}$`)
)

func validAttachmentID(id string) bool { return validAttachmentIDRe.MatchString(id) }

// persistedState is the small metadata document. Message bodies are NOT stored here any more:
// they live in append-only per-conversation logs under data/messages/<conversation_id>.jsonl.
type persistedState struct {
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

	// LegacyMessages only exists so schema <= 2 files can be migrated in place on first open.
	LegacyMessages []*model.Message `json:"messages,omitempty"`
}

// Store is the thread-safe persistence layer.
type Store struct {
	mu                   sync.RWMutex
	dataDir              string
	logDir               string
	blobsDir             string
	statePath            string
	maxConversationBytes int64
	state                persistedState

	agentByToken map[string]string // token hash -> id
	regByToken   map[string]string // token hash -> token_id
	logs         map[string]*convLog
	msgLoc       map[string]msgLoc // sender|client_message_id -> location

	onBanChange func()
	onCfgChange func(model.SecurityConfig)
}

// Open loads or initialises the store rooted at dataDir.
func Open(dataDir string) (*Store, error) {
	for _, d := range []string{dataDir, filepath.Join(dataDir, logDirName), filepath.Join(dataDir, blobsDirName)} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return nil, fmt.Errorf("create %s: %w", d, err)
		}
	}

	s := &Store{
		dataDir:              dataDir,
		logDir:               filepath.Join(dataDir, logDirName),
		blobsDir:             filepath.Join(dataDir, blobsDirName),
		statePath:            filepath.Join(dataDir, stateFileName),
		maxConversationBytes: DefaultMaxConversationBytes,
		agentByToken:         make(map[string]string),
		regByToken:           make(map[string]string),
		logs:                 make(map[string]*convLog),
		msgLoc:               make(map[string]msgLoc),
		state: persistedState{
			SchemaVersion:      stateSchema,
			SecurityConfig:     model.DefaultSecurityConfig(),
			RegistrationTokens: make(map[string]*model.RegistrationToken),
			Agents:             make(map[string]*model.Agent),
			Conversations:      make(map[string]*model.Conversation),
			Attachments:        make(map[string]*model.AttachmentRecord),
			IPBans:             make(map[string]*model.IPBan),
			AuditEvents:        []model.AuditEvent{},
		},
	}

	raw, err := os.ReadFile(s.statePath)
	switch {
	case err == nil:
		if err := json.Unmarshal(raw, &s.state); err != nil {
			return nil, fmt.Errorf("parse %s: %w", stateFileName, err)
		}
	case !os.IsNotExist(err):
		return nil, fmt.Errorf("read state: %w", err)
	}

	s.normaliseLocked()

	if len(s.state.LegacyMessages) > 0 {
		if err := s.migrateLegacyMessagesLocked(); err != nil {
			return nil, fmt.Errorf("migrate legacy messages: %w", err)
		}
		// Migration wrote the logs; drop the partial in-memory index so the scan below
		// rebuilds it exactly once (otherwise entries would be counted twice).
		s.logs = make(map[string]*convLog)
		s.msgLoc = make(map[string]msgLoc)
	}
	if err := s.loadLogsLocked(); err != nil {
		return nil, fmt.Errorf("load message logs: %w", err)
	}
	if err := s.saveLocked(); err != nil {
		return nil, err
	}
	return s, nil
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

func (s *Store) saveLocked() error {
	s.state.LegacyMessages = nil
	data, err := json.Marshal(&s.state)
	if err != nil {
		return fmt.Errorf("marshal state: %w", err)
	}
	return atomicWriteFile(s.statePath, data)
}

func atomicWriteFile(path string, data []byte) error {
	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, path)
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
	s.state.AuditEvents = append(s.state.AuditEvents, model.AuditEvent{
		ID:        randomID("evt_"),
		Timestamp: time.Now().UTC(),
		Type:      evType,
		ClientIP:  clientIP,
		Actor:     actor,
		Detail:    detail,
	})
	if n := len(s.state.AuditEvents); n > maxAuditEvents {
		s.state.AuditEvents = append([]model.AuditEvent(nil), s.state.AuditEvents[n-maxAuditEvents:]...)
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
	b := make([]byte, numBytes)
	_, _ = randRead(b)
	return prefix + hexEncode(b)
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
