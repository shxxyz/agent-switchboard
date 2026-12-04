package store

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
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
	maxAuditEvents              = 500
	stateFileName               = "state.json"
	blobsDirName                = "blobs"
	DefaultMaxConversationBytes = 256 * 1024 * 1024 // 256 MiB per conversation
	MaxAttachmentBytes          = 64 * 1024 * 1024  // 64 MiB per single encrypted attachment
	DefaultHistoryLimit         = 10
	MaxHistoryLimit             = 50
)

var (
	ErrNotFound          = errors.New("not found")
	ErrAlreadyExists     = errors.New("already exists")
	ErrInvalidToken      = errors.New("invalid or expired token")
	ErrTokenAlreadyBound = errors.New("token already registered and bound to an agent")
	ErrForbidden         = errors.New("forbidden")
	ErrInvalidArgument   = errors.New("invalid argument")
	ErrSignatureInvalid  = errors.New("signature verification failed")

	validAgentIDRe = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{1,62}$`)
)

type persistedState struct {
	SchemaVersion      int                                 `json:"schema_version"`
	NextSeq            int64                               `json:"next_seq"`
	AdminPasswordHash  string                              `json:"admin_password_hash,omitempty"`
	AdminPasswordSalt  string                              `json:"admin_password_salt,omitempty"`
	SecurityConfig     model.SecurityConfig                `json:"security_config"`
	RegistrationTokens map[string]*model.RegistrationToken `json:"registration_tokens"`
	Agents             map[string]*model.Agent             `json:"agents"`
	Conversations      map[string]*model.Conversation      `json:"conversations"`
	Messages           []*model.Message                    `json:"messages"`
	Attachments        map[string]*model.AttachmentRecord  `json:"attachments"`
	IPBans             map[string]*model.IPBan             `json:"ip_bans"`
	AuditEvents        []model.AuditEvent                  `json:"audit_events"`
}

// Store provides thread-safe, durable persistence for all switchboard state.
type Store struct {
	mu                   sync.RWMutex
	dataDir              string
	blobsDir             string
	statePath            string
	maxConversationBytes int64
	state                persistedState
	agentByToken         map[string]string         // token_hash -> agent_id
	regByToken           map[string]string         // token_hash -> token_id
	msgByClient          map[string]*model.Message // sender:client_msg_id -> msg
	onBanChange          func()
	onCfgChange          func(model.SecurityConfig)
}

// Open loads existing state from dataDir/state.json or initializes a fresh store.
func Open(dataDir string) (*Store, error) {
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return nil, fmt.Errorf("create data dir: %w", err)
	}
	blobsDir := filepath.Join(dataDir, blobsDirName)
	if err := os.MkdirAll(blobsDir, 0o700); err != nil {
		return nil, fmt.Errorf("create blobs dir: %w", err)
	}
	s := &Store{
		dataDir:              dataDir,
		blobsDir:             blobsDir,
		statePath:            filepath.Join(dataDir, stateFileName),
		maxConversationBytes: DefaultMaxConversationBytes,
		agentByToken:         make(map[string]string),
		regByToken:           make(map[string]string),
		msgByClient:          make(map[string]*model.Message),
		state: persistedState{
			SchemaVersion:      2,
			SecurityConfig:     model.DefaultSecurityConfig(),
			RegistrationTokens: make(map[string]*model.RegistrationToken),
			Agents:             make(map[string]*model.Agent),
			Conversations:      make(map[string]*model.Conversation),
			Messages:           []*model.Message{},
			Attachments:        make(map[string]*model.AttachmentRecord),
			IPBans:             make(map[string]*model.IPBan),
			AuditEvents:        []model.AuditEvent{},
		},
	}

	raw, err := os.ReadFile(s.statePath)
	if err != nil {
		if !os.IsNotExist(err) {
			return nil, fmt.Errorf("read state: %w", err)
		}
		if err := s.saveLocked(); err != nil {
			return nil, err
		}
		return s, nil
	}

	if err := json.Unmarshal(raw, &s.state); err != nil {
		return nil, fmt.Errorf("parse state.json: %w", err)
	}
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
	for _, c := range s.state.Conversations {
		if c.MaxStorageBytes <= 0 {
			c.MaxStorageBytes = s.maxConversationBytes
		}
	}
	if s.state.SecurityConfig.RequestsPerSecond <= 0 {
		s.state.SecurityConfig = model.DefaultSecurityConfig()
	}
	if s.state.SecurityConfig.MCPAuthMode == "" {
		s.state.SecurityConfig.MCPAuthMode = "token_in_header_or_tool"
	}
	s.rebuildIndexesLocked()
	return s, nil
}

// SetMaxConversationBytes overrides the per-conversation storage quota (defaults to 256 MiB).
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

// SetSecurityCallbacks registers hooks invoked whenever IP bans or SecurityConfig change.
func (s *Store) SetSecurityCallbacks(onBanChange func(), onCfgChange func(model.SecurityConfig)) {
	s.mu.Lock()
	s.onBanChange = onBanChange
	s.onCfgChange = onCfgChange
	s.mu.Unlock()
}

func (s *Store) rebuildIndexesLocked() {
	s.agentByToken = make(map[string]string, len(s.state.Agents))
	for id, ag := range s.state.Agents {
		if ag.TokenHash != "" {
			s.agentByToken[ag.TokenHash] = id
		}
	}
	s.regByToken = make(map[string]string, len(s.state.RegistrationTokens))
	for id, tok := range s.state.RegistrationTokens {
		if tok.TokenHash != "" {
			s.regByToken[tok.TokenHash] = id
		}
	}
	s.msgByClient = make(map[string]*model.Message)
	for _, m := range s.state.Messages {
		if m.ClientMessageID != "" {
			s.msgByClient[m.SenderAgentID+":"+m.ClientMessageID] = m
		}
	}
}

func (s *Store) saveLocked() error {
	data, err := json.MarshalIndent(&s.state, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal state: %w", err)
	}
	tmpPath := s.statePath + ".tmp"
	f, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return fmt.Errorf("open temp state: %w", err)
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return fmt.Errorf("write temp state: %w", err)
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return fmt.Errorf("sync temp state: %w", err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("close temp state: %w", err)
	}
	if err := os.Rename(tmpPath, s.statePath); err != nil {
		return fmt.Errorf("rename temp state: %w", err)
	}
	return nil
}

// HashToken returns SHA-256 hex digest of a secret token.
func HashToken(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}

// RandomToken creates a prefixed cryptographically random URL-safe hex token.
func RandomToken(prefix string, numBytes int) string {
	b := make([]byte, numBytes)
	_, _ = rand.Read(b)
	return prefix + hex.EncodeToString(b)
}

func randomID(prefix string) string {
	return RandomToken(prefix, 8)
}

// --- Admin Credentials ---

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

// --- Security Config & IP Blacklist ---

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
	sort.Slice(out, func(i, j int) bool {
		return out[i].CreatedAt.After(out[j].CreatedAt)
	})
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

// --- Audit Events ---

func (s *Store) RecordAudit(evType, clientIP, actor, detail string) {
	s.mu.Lock()
	s.appendAuditLocked(evType, clientIP, actor, detail)
	s.mu.Unlock()
}

func (s *Store) appendAuditLocked(evType, clientIP, actor, detail string) {
	ev := model.AuditEvent{
		ID:        randomID("evt_"),
		Timestamp: time.Now().UTC(),
		Type:      evType,
		ClientIP:  clientIP,
		Actor:     actor,
		Detail:    detail,
	}
	s.state.AuditEvents = append(s.state.AuditEvents, ev)
	if len(s.state.AuditEvents) > maxAuditEvents {
		s.state.AuditEvents = s.state.AuditEvents[len(s.state.AuditEvents)-maxAuditEvents:]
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

// --- Registration Tokens ---

func (s *Store) CreateRegistrationToken(label, suggestedAgentID string, maxUses int, ttlSeconds int) (*model.RegistrationTokenView, string, error) {
	label = strings.TrimSpace(label)
	if label == "" {
		label = "Agent Auth Token"
	}
	suggestedAgentID = strings.TrimSpace(strings.ToLower(suggestedAgentID))
	if suggestedAgentID != "" && !validAgentIDRe.MatchString(suggestedAgentID) {
		return nil, "", fmt.Errorf("%w: invalid suggested_agent_id (use lowercase a-z, 0-9, ., _, -)", ErrInvalidArgument)
	}
	// Strictly single-use for registration; once registered, the same token binds permanently to the agent.
	_ = maxUses

	rawToken := RandomToken("sb_tok_", 28)
	tokHash := HashToken(rawToken)
	now := time.Now().UTC()
	var exp *time.Time
	if ttlSeconds > 0 {
		t := now.Add(time.Duration(ttlSeconds) * time.Second)
		exp = &t
	}

	tok := &model.RegistrationToken{
		ID:               randomID("tok_"),
		Label:            label,
		SuggestedAgentID: suggestedAgentID,
		TokenHash:        tokHash,
		TokenPrefix:      rawToken[:15] + "...",
		MaxUses:          1,
		ExpiresAt:        exp,
		CreatedAt:        now,
	}

	s.mu.Lock()
	s.state.RegistrationTokens[tok.ID] = tok
	s.regByToken[tokHash] = tok.ID
	s.appendAuditLocked("reg_token_created", "", "admin", fmt.Sprintf("Created single-use agent token %s (%s)", tok.ID, label))
	err := s.saveLocked()
	s.mu.Unlock()
	if err != nil {
		return nil, "", err
	}
	view := regTokenToView(tok, now)
	return &view, rawToken, nil
}

func (s *Store) ListRegistrationTokens() []model.RegistrationTokenView {
	s.mu.RLock()
	defer s.mu.RUnlock()
	now := time.Now().UTC()
	out := make([]model.RegistrationTokenView, 0, len(s.state.RegistrationTokens))
	for _, t := range s.state.RegistrationTokens {
		out = append(out, regTokenToView(t, now))
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].CreatedAt.After(out[j].CreatedAt)
	})
	return out
}

func (s *Store) RevokeRegistrationToken(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	tok, ok := s.state.RegistrationTokens[id]
	if !ok {
		return ErrNotFound
	}
	tok.Revoked = true
	// If this token was bound to an agent, immediately revoke its active auth mapping as well.
	if tok.BoundAgentID != "" {
		if ag, exists := s.state.Agents[tok.BoundAgentID]; exists && ag.TokenHash == tok.TokenHash {
			delete(s.agentByToken, ag.TokenHash)
			ag.TokenHash = ""
			ag.TokenPrefix = "(revoked)"
		}
	}
	s.appendAuditLocked("reg_token_revoked", "", "admin", "Revoked token "+id)
	return s.saveLocked()
}

func (s *Store) DeleteRegistrationToken(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	tok, ok := s.state.RegistrationTokens[id]
	if !ok {
		return ErrNotFound
	}
	if tok.BoundAgentID != "" {
		if ag, exists := s.state.Agents[tok.BoundAgentID]; exists && ag.TokenHash == tok.TokenHash {
			delete(s.agentByToken, ag.TokenHash)
			ag.TokenHash = ""
			ag.TokenPrefix = "(revoked)"
		}
	}
	delete(s.regByToken, tok.TokenHash)
	delete(s.state.RegistrationTokens, id)
	return s.saveLocked()
}

// ValidateRegistrationToken checks if rawToken is a currently valid registration token.
func (s *Store) ValidateRegistrationToken(rawToken string) (*model.RegistrationToken, error) {
	if rawToken == "" {
		return nil, ErrInvalidToken
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	id, ok := s.regByToken[HashToken(rawToken)]
	if !ok {
		return nil, ErrInvalidToken
	}
	tok := s.state.RegistrationTokens[id]
	if tok == nil || tok.Status(time.Now().UTC()) != "active" {
		return nil, ErrInvalidToken
	}
	cp := *tok
	return &cp, nil
}

func regTokenToView(t *model.RegistrationToken, now time.Time) model.RegistrationTokenView {
	return model.RegistrationTokenView{
		ID:               t.ID,
		Label:            t.Label,
		SuggestedAgentID: t.SuggestedAgentID,
		TokenPrefix:      t.TokenPrefix,
		Status:           t.Status(now),
		MaxUses:          1,
		UsedCount:        t.UsedCount,
		BoundAgentID:     t.BoundAgentID,
		BoundAt:          t.BoundAt,
		UsedByAgents:     append([]string(nil), t.UsedByAgents...),
		ExpiresAt:        t.ExpiresAt,
		Revoked:          t.Revoked,
		CreatedAt:        t.CreatedAt,
	}
}

// --- Agents & Multi-Public-Key Management ---

// RegisterAgentInput contains the parameters supplied by an agent during registration.
type RegisterAgentInput struct {
	RegistrationToken string
	AgentID           string
	DisplayName       string
	Description       string
	Capabilities      []string
	PublicKeys        []pqc.PublicKeyBundle
}

// RegisterAgent consumes a registration token, cryptographically validates every submitted
// hybrid PQC public key, creates (or adds keys to) the agent, and issues an agent_token.
func (s *Store) RegisterAgent(in RegisterAgentInput) (*model.Agent, string, error) {
	if in.RegistrationToken == "" {
		return nil, "", fmt.Errorf("%w: registration_token is required", ErrInvalidToken)
	}
	if len(in.PublicKeys) == 0 {
		return nil, "", fmt.Errorf("%w: at least one post-quantum public key bundle is required", ErrInvalidArgument)
	}

	now := time.Now().UTC()
	validatedKeys := make([]model.PublicKeyRecord, 0, len(in.PublicKeys))
	seenKeyID := make(map[string]struct{}, len(in.PublicKeys))
	for i := range in.PublicKeys {
		kb := in.PublicKeys[i]
		keyID, err := pqc.ValidatePublicKeyBundle(&kb)
		if err != nil {
			return nil, "", fmt.Errorf("%w: public_keys[%d]: %v", ErrInvalidArgument, i, err)
		}
		if _, dup := seenKeyID[keyID]; dup {
			continue
		}
		seenKeyID[keyID] = struct{}{}
		validatedKeys = append(validatedKeys, model.PublicKeyRecord{
			KeyID:               keyID,
			Label:               kb.Label,
			EncryptionAlgorithm: kb.EncryptionAlgorithm,
			EncryptionPublicKey: kb.EncryptionPublicKey,
			SigningAlgorithm:    kb.SigningAlgorithm,
			SigningPublicKey:    kb.SigningPublicKey,
			CreatedAt:           now,
		})
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	tokHash := HashToken(in.RegistrationToken)
	regID, ok := s.regByToken[tokHash]
	if !ok {
		return nil, "", ErrInvalidToken
	}
	regTok := s.state.RegistrationTokens[regID]
	if regTok == nil || regTok.Revoked {
		return nil, "", ErrInvalidToken
	}
	// Boundary condition: each token can ONLY register ONCE; once registered, it is bound to that account.
	if regTok.BoundAgentID != "" || regTok.UsedCount >= 1 {
		return nil, "", fmt.Errorf("%w: token is already bound to agent %q and cannot be used to register again",
			ErrTokenAlreadyBound, regTok.BoundAgentID)
	}
	if regTok.ExpiresAt != nil && now.After(*regTok.ExpiresAt) {
		return nil, "", fmt.Errorf("%w: registration token expired", ErrInvalidToken)
	}

	agentID := strings.TrimSpace(strings.ToLower(in.AgentID))
	if agentID == "" {
		agentID = regTok.SuggestedAgentID
	}
	if agentID == "" {
		agentID = slugify(in.DisplayName)
	}
	if !validAgentIDRe.MatchString(agentID) {
		return nil, "", fmt.Errorf("%w: invalid agent_id %q (use 2-63 lowercase letters, digits, '.', '_', '-')", ErrInvalidArgument, agentID)
	}
	if _, exists := s.state.Agents[agentID]; exists {
		return nil, "", fmt.Errorf("%w: agent_id %q is already registered", ErrAlreadyExists, agentID)
	}

	displayName := strings.TrimSpace(in.DisplayName)
	if displayName == "" {
		displayName = agentID
	}
	caps := in.Capabilities
	if len(caps) == 0 {
		caps = []string{"mcp", "poll", "wss"}
	}

	// Bind the EXACT SAME token permanently to this newly registered agent account.
	ag := &model.Agent{
		ID:            agentID,
		DisplayName:   displayName,
		Description:   strings.TrimSpace(in.Description),
		Capabilities:  caps,
		PublicKeys:    validatedKeys,
		TokenHash:     tokHash,
		TokenPrefix:   regTok.TokenPrefix,
		CreatedAt:     now,
		UpdatedAt:     now,
		LastSeenAt:    &now,
		RegisteredVia: regTok.ID,
	}

	s.state.Agents[agentID] = ag
	s.agentByToken[tokHash] = agentID
	regTok.UsedCount = 1
	regTok.BoundAgentID = agentID
	regTok.BoundAt = &now
	regTok.UsedByAgents = []string{agentID}

	s.appendAuditLocked("agent_registered", "", agentID, fmt.Sprintf("Registered agent %q with %d PQC key(s); token %s permanently bound", displayName, len(validatedKeys), regTok.ID))
	if err := s.saveLocked(); err != nil {
		return nil, "", err
	}

	cp := cloneAgent(ag)
	return cp, in.RegistrationToken, nil
}

// AuthenticateAgent resolves an agent_token to an active Agent.
func (s *Store) AuthenticateAgent(rawToken string) (*model.Agent, error) {
	if rawToken == "" {
		return nil, ErrInvalidToken
	}
	h := HashToken(rawToken)
	s.mu.RLock()
	agentID, ok := s.agentByToken[h]
	if !ok {
		s.mu.RUnlock()
		return nil, ErrInvalidToken
	}
	ag := s.state.Agents[agentID]
	if ag == nil || ag.Disabled {
		s.mu.RUnlock()
		return nil, ErrInvalidToken
	}
	cp := cloneAgent(ag)
	s.mu.RUnlock()
	return cp, nil
}

func (s *Store) TouchAgentSeen(agentID string) {
	now := time.Now().UTC()
	s.mu.Lock()
	if ag, ok := s.state.Agents[agentID]; ok {
		ag.LastSeenAt = &now
	}
	s.mu.Unlock()
}

func (s *Store) GetAgent(agentID string) (*model.Agent, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	ag, ok := s.state.Agents[agentID]
	if !ok {
		return nil, ErrNotFound
	}
	return cloneAgent(ag), nil
}

func (s *Store) ListAgents() []*model.Agent {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]*model.Agent, 0, len(s.state.Agents))
	for _, ag := range s.state.Agents {
		out = append(out, cloneAgent(ag))
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].CreatedAt.Before(out[j].CreatedAt)
	})
	return out
}

func (s *Store) AddAgentKey(agentID string, kb pqc.PublicKeyBundle) (*model.PublicKeyRecord, error) {
	keyID, err := pqc.ValidatePublicKeyBundle(&kb)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidArgument, err)
	}
	now := time.Now().UTC()

	s.mu.Lock()
	defer s.mu.Unlock()
	ag, ok := s.state.Agents[agentID]
	if !ok {
		return nil, ErrNotFound
	}
	for _, existing := range ag.PublicKeys {
		if existing.KeyID == keyID && existing.IsActive() {
			return nil, fmt.Errorf("%w: key %q already active", ErrAlreadyExists, keyID)
		}
	}
	rec := model.PublicKeyRecord{
		KeyID:               keyID,
		Label:               kb.Label,
		EncryptionAlgorithm: kb.EncryptionAlgorithm,
		EncryptionPublicKey: kb.EncryptionPublicKey,
		SigningAlgorithm:    kb.SigningAlgorithm,
		SigningPublicKey:    kb.SigningPublicKey,
		CreatedAt:           now,
	}
	ag.PublicKeys = append(ag.PublicKeys, rec)
	ag.UpdatedAt = now
	s.appendAuditLocked("agent_key_added", "", agentID, "Added PQC public key "+keyID)
	if err := s.saveLocked(); err != nil {
		return nil, err
	}
	return &rec, nil
}

func (s *Store) RevokeAgentKey(agentID, keyID string) error {
	now := time.Now().UTC()
	s.mu.Lock()
	defer s.mu.Unlock()
	ag, ok := s.state.Agents[agentID]
	if !ok {
		return ErrNotFound
	}
	found := false
	for i := range ag.PublicKeys {
		if ag.PublicKeys[i].KeyID == keyID {
			if ag.PublicKeys[i].RevokedAt == nil {
				ag.PublicKeys[i].RevokedAt = &now
			}
			found = true
			break
		}
	}
	if !found {
		return ErrNotFound
	}
	ag.UpdatedAt = now
	s.appendAuditLocked("agent_key_revoked", "", agentID, "Revoked PQC public key "+keyID)
	return s.saveLocked()
}

func (s *Store) SetAgentDisabled(agentID string, disabled bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	ag, ok := s.state.Agents[agentID]
	if !ok {
		return ErrNotFound
	}
	ag.Disabled = disabled
	ag.UpdatedAt = time.Now().UTC()
	action := "enabled"
	if disabled {
		action = "disabled"
	}
	s.appendAuditLocked("agent_"+action, "", "admin", fmt.Sprintf("Agent %s %s", agentID, action))
	return s.saveLocked()
}

func (s *Store) RotateAgentToken(agentID string) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	ag, ok := s.state.Agents[agentID]
	if !ok {
		return "", ErrNotFound
	}
	if ag.TokenHash != "" {
		delete(s.agentByToken, ag.TokenHash)
		if oldRegID, exists := s.regByToken[ag.TokenHash]; exists {
			if oldTok, ok := s.state.RegistrationTokens[oldRegID]; ok {
				oldTok.Revoked = true
			}
		}
	}
	raw := RandomToken("sb_tok_", 28)
	h := HashToken(raw)
	now := time.Now().UTC()
	ag.TokenHash = h
	ag.TokenPrefix = raw[:15] + "..."
	ag.UpdatedAt = now
	s.agentByToken[h] = agentID

	// Record rotated bound token in RegistrationTokens so WebUI stays in sync and cannot be re-registered.
	newTok := &model.RegistrationToken{
		ID:               randomID("tok_"),
		Label:            ag.DisplayName + " (rotated)",
		SuggestedAgentID: ag.ID,
		TokenHash:        h,
		TokenPrefix:      ag.TokenPrefix,
		MaxUses:          1,
		UsedCount:        1,
		BoundAgentID:     ag.ID,
		BoundAt:          &now,
		UsedByAgents:     []string{ag.ID},
		CreatedAt:        now,
	}
	s.state.RegistrationTokens[newTok.ID] = newTok
	s.regByToken[h] = newTok.ID
	ag.RegisteredVia = newTok.ID

	s.appendAuditLocked("agent_token_rotated", "", "admin", "Rotated bound token for "+agentID)
	if err := s.saveLocked(); err != nil {
		return "", err
	}
	return raw, nil
}

func (s *Store) DeleteAgent(agentID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	ag, ok := s.state.Agents[agentID]
	if !ok {
		return ErrNotFound
	}
	delete(s.agentByToken, ag.TokenHash)
	delete(s.state.Agents, agentID)
	s.appendAuditLocked("agent_deleted", "", "admin", "Deleted agent "+agentID)
	return s.saveLocked()
}

// --- Conversations ---

func (s *Store) CreateOrGetConversation(creatorAgentID, title, convType string, participantIDs []string) (*model.Conversation, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	pSet := make(map[string]struct{}, len(participantIDs)+1)
	if creatorAgentID != "" {
		pSet[creatorAgentID] = struct{}{}
	}
	for _, id := range participantIDs {
		id = strings.TrimSpace(id)
		if id != "" {
			pSet[id] = struct{}{}
		}
	}
	if len(pSet) < 2 {
		return nil, false, fmt.Errorf("%w: conversation requires at least 2 distinct participants", ErrInvalidArgument)
	}

	participants := make([]string, 0, len(pSet))
	for id := range pSet {
		if _, exists := s.state.Agents[id]; !exists {
			return nil, false, fmt.Errorf("%w: participant agent %q not found", ErrNotFound, id)
		}
		participants = append(participants, id)
	}
	sort.Strings(participants)

	if convType == "" {
		if len(participants) == 2 {
			convType = "direct"
		} else {
			convType = "group"
		}
	}
	if convType != "direct" && convType != "group" {
		return nil, false, fmt.Errorf("%w: type must be 'direct' or 'group'", ErrInvalidArgument)
	}
	if len(participants) > 2 {
		convType = "group"
	}

	// For 1-on-1 direct chats, deduplicate so two agents share a single canonical DM room.
	if convType == "direct" {
		for _, c := range s.state.Conversations {
			if c.Type == "direct" && equalStringSlices(c.Participants, participants) {
				return cloneConversation(c), false, nil
			}
		}
	}

	now := time.Now().UTC()
	if title == "" {
		names := make([]string, 0, len(participants))
		for _, pid := range participants {
			names = append(names, s.state.Agents[pid].DisplayName)
		}
		title = strings.Join(names, " ↔ ")
	}
	conv := &model.Conversation{
		ID:              randomID("conv_"),
		Type:            convType,
		Title:           title,
		Participants:    participants,
		ReadCursors:     make(map[string]int64, len(participants)),
		MaxStorageBytes: s.maxConversationBytes,
		CreatedAt:       now,
		CreatedBy:       creatorAgentID,
	}
	s.state.Conversations[conv.ID] = conv
	s.appendAuditLocked("conversation_created", "", creatorAgentID, fmt.Sprintf("Created %s conversation %s (%s)", convType, conv.ID, title))
	if err := s.saveLocked(); err != nil {
		return nil, false, err
	}
	return cloneConversation(conv), true, nil
}

func (s *Store) GetConversation(convID string) (*model.Conversation, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	c, ok := s.state.Conversations[convID]
	if !ok {
		return nil, ErrNotFound
	}
	return cloneConversation(c), nil
}

func (s *Store) ListConversationsForAgent(agentID string) []*model.Conversation {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]*model.Conversation, 0)
	for _, c := range s.state.Conversations {
		if agentID == "" || containsString(c.Participants, agentID) {
			out = append(out, cloneConversation(c))
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].LastMessageSeq != out[j].LastMessageSeq {
			return out[i].LastMessageSeq > out[j].LastMessageSeq
		}
		return out[i].CreatedAt.After(out[j].CreatedAt)
	})
	return out
}

func (s *Store) UnreadCountForAgent(convID, agentID string) int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.unreadCountLocked(convID, agentID)
}

func (s *Store) unreadCountLocked(convID, agentID string) int {
	c, ok := s.state.Conversations[convID]
	if !ok {
		return 0
	}
	lastRead := c.ReadCursors[agentID]
	count := 0
	for _, m := range s.state.Messages {
		if m.ConversationID == convID && m.Seq > lastRead && m.SenderAgentID != agentID {
			count++
		}
	}
	return count
}

// --- Messages & Read Receipts ---

type SendMessageInput struct {
	SenderAgentID   string
	ConversationID  string
	ToAgentIDs      []string
	Envelope        pqc.Envelope
	AttachmentBlobs map[string][]byte // optional raw encrypted binary streams keyed by attachment_id
	ReplyToID       string
	ClientMessageID string
	Metadata        map[string]string
}

// SendMessage validates participants, verifies the sender's hybrid ML-DSA+Ed25519 signature,
// validates recipient wrapped key targets, persists the encrypted envelope, and returns it.
func (s *Store) SendMessage(in SendMessageInput) (*model.Message, *model.Conversation, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	sender, ok := s.state.Agents[in.SenderAgentID]
	if !ok || sender.Disabled {
		return nil, nil, ErrForbidden
	}

	// Idempotency check if client_message_id was provided.
	if in.ClientMessageID != "" {
		if existing, dup := s.msgByClient[in.SenderAgentID+":"+in.ClientMessageID]; dup {
			return cloneMessage(existing), cloneConversation(s.state.Conversations[existing.ConversationID]), nil
		}
	}

	// Resolve or auto-create conversation.
	var conv *model.Conversation
	if in.ConversationID != "" {
		c, exists := s.state.Conversations[in.ConversationID]
		if !exists {
			return nil, nil, fmt.Errorf("%w: conversation %q not found", ErrNotFound, in.ConversationID)
		}
		if !containsString(c.Participants, in.SenderAgentID) {
			return nil, nil, fmt.Errorf("%w: agent %q is not a participant of %q", ErrForbidden, in.SenderAgentID, c.ID)
		}
		conv = c
	} else {
		if len(in.ToAgentIDs) == 0 {
			return nil, nil, fmt.Errorf("%w: either conversation_id or to_agent_ids is required", ErrInvalidArgument)
		}
		// Resolve participant set.
		pSet := map[string]struct{}{in.SenderAgentID: {}}
		for _, to := range in.ToAgentIDs {
			to = strings.TrimSpace(to)
			if to == "" {
				continue
			}
			if _, exists := s.state.Agents[to]; !exists {
				return nil, nil, fmt.Errorf("%w: target agent %q not found", ErrNotFound, to)
			}
			pSet[to] = struct{}{}
		}
		if len(pSet) < 2 {
			return nil, nil, fmt.Errorf("%w: at least one other recipient agent is required", ErrInvalidArgument)
		}
		participants := make([]string, 0, len(pSet))
		for id := range pSet {
			participants = append(participants, id)
		}
		sort.Strings(participants)
		convType := "direct"
		if len(participants) > 2 {
			convType = "group"
		}
		for _, c := range s.state.Conversations {
			if c.Type == convType && equalStringSlices(c.Participants, participants) {
				conv = c
				break
			}
		}
		if conv == nil {
			names := make([]string, 0, len(participants))
			for _, pid := range participants {
				names = append(names, s.state.Agents[pid].DisplayName)
			}
			conv = &model.Conversation{
				ID:              randomID("conv_"),
				Type:            convType,
				Title:           strings.Join(names, " ↔ "),
				Participants:    participants,
				ReadCursors:     make(map[string]int64, len(participants)),
				MaxStorageBytes: s.maxConversationBytes,
				CreatedAt:       time.Now().UTC(),
				CreatedBy:       in.SenderAgentID,
			}
			s.state.Conversations[conv.ID] = conv
		}
	}

	// Find the sender's active signing key referenced by envelope.signature.signer_key_id.
	var signerPub *pqc.PublicKeyBundle
	for _, k := range sender.PublicKeys {
		if k.KeyID == in.Envelope.Signature.SignerKeyID && k.IsActive() {
			b := k.ToBundle()
			signerPub = &b
			break
		}
	}
	if signerPub == nil {
		return nil, nil, fmt.Errorf("%w: signer_key_id %q is not an active key of agent %q",
			ErrSignatureInvalid, in.Envelope.Signature.SignerKeyID, in.SenderAgentID)
	}

	// Verify BOTH ML-DSA and Ed25519 signatures over canonical transcript.
	sigMeta := pqc.SigningMetadata{
		ConversationID: conv.ID,
		SenderAgentID:  in.SenderAgentID,
	}
	if err := pqc.VerifyEnvelopeSignature(&in.Envelope, signerPub, sigMeta); err != nil {
		s.appendAuditLocked("signature_rejected", "", in.SenderAgentID, err.Error())
		return nil, nil, fmt.Errorf("%w: %v", ErrSignatureInvalid, err)
	}

	// Verify wrapped_keys reference valid participant agents & active keys.
	if len(in.Envelope.WrappedKeys) == 0 {
		return nil, nil, fmt.Errorf("%w: envelope.wrapped_keys cannot be empty", ErrInvalidArgument)
	}
	for _, wk := range in.Envelope.WrappedKeys {
		if !containsString(conv.Participants, wk.RecipientAgentID) {
			return nil, nil, fmt.Errorf("%w: wrapped_key recipient %q is not a participant in %q",
				ErrInvalidArgument, wk.RecipientAgentID, conv.ID)
		}
		targetAg := s.state.Agents[wk.RecipientAgentID]
		keyFound := false
		for _, k := range targetAg.PublicKeys {
			if k.KeyID == wk.RecipientKeyID && k.IsActive() {
				keyFound = true
				break
			}
		}
		if !keyFound {
			return nil, nil, fmt.Errorf("%w: wrapped_key %q is not an active key of %q",
				ErrInvalidArgument, wk.RecipientKeyID, wk.RecipientAgentID)
		}
	}

	now := time.Now().UTC()
	msgID := randomID("msg_")

	// Validate and persist encrypted binary attachments referenced by envelope.attachments.
	var totalAttBytes int64
	boundAttachments := make([]*model.AttachmentRecord, 0, len(in.Envelope.Attachments))
	writtenBlobIDs := make([]string, 0)
	cleanupWritten := func() {
		for _, bid := range writtenBlobIDs {
			_ = os.Remove(s.blobPath(bid))
		}
	}

	for _, ref := range in.Envelope.Attachments {
		if !validAttachmentID(ref.AttachmentID) {
			cleanupWritten()
			return nil, nil, fmt.Errorf("%w: invalid attachment_id %q", ErrInvalidArgument, ref.AttachmentID)
		}
		if rawBytes, hasInline := in.AttachmentBlobs[ref.AttachmentID]; hasInline {
			if int64(len(rawBytes)) > MaxAttachmentBytes {
				cleanupWritten()
				return nil, nil, fmt.Errorf("%w: attachment %q exceeds max size %d bytes", ErrInvalidArgument, ref.AttachmentID, MaxAttachmentBytes)
			}
			sum := sha256.Sum256(rawBytes)
			gotHash := hex.EncodeToString(sum[:])
			if ref.CiphertextSHA256 != "" && gotHash != ref.CiphertextSHA256 {
				cleanupWritten()
				return nil, nil, fmt.Errorf("%w: attachment %q ciphertext_sha256 mismatch", ErrInvalidArgument, ref.AttachmentID)
			}
			if ref.SizeBytes > 0 && ref.SizeBytes != int64(len(rawBytes)) {
				cleanupWritten()
				return nil, nil, fmt.Errorf("%w: attachment %q size_bytes mismatch", ErrInvalidArgument, ref.AttachmentID)
			}
			if err := s.writeBlobFile(ref.AttachmentID, rawBytes); err != nil {
				cleanupWritten()
				return nil, nil, fmt.Errorf("persist attachment blob %q: %w", ref.AttachmentID, err)
			}
			writtenBlobIDs = append(writtenBlobIDs, ref.AttachmentID)
			rec := &model.AttachmentRecord{
				ID:               ref.AttachmentID,
				ConversationID:   conv.ID,
				MessageID:        msgID,
				UploaderAgentID:  in.SenderAgentID,
				ContentType:      ref.ContentType,
				Filename:         ref.Filename,
				CiphertextSHA256: gotHash,
				SizeBytes:        int64(len(rawBytes)),
				CreatedAt:        now,
			}
			boundAttachments = append(boundAttachments, rec)
			totalAttBytes += rec.SizeBytes
		} else {
			staged, exists := s.state.Attachments[ref.AttachmentID]
			if !exists {
				cleanupWritten()
				return nil, nil, fmt.Errorf("%w: attachment %q not uploaded or attached", ErrNotFound, ref.AttachmentID)
			}
			if staged.UploaderAgentID != in.SenderAgentID {
				cleanupWritten()
				return nil, nil, fmt.Errorf("%w: attachment %q belongs to another agent", ErrForbidden, ref.AttachmentID)
			}
			if staged.MessageID != "" {
				cleanupWritten()
				return nil, nil, fmt.Errorf("%w: attachment %q is already bound to another message", ErrAlreadyExists, ref.AttachmentID)
			}
			if ref.CiphertextSHA256 != "" && staged.CiphertextSHA256 != ref.CiphertextSHA256 {
				cleanupWritten()
				return nil, nil, fmt.Errorf("%w: staged attachment %q ciphertext_sha256 mismatch", ErrInvalidArgument, ref.AttachmentID)
			}
			staged.ConversationID = conv.ID
			staged.MessageID = msgID
			if ref.ContentType != "" {
				staged.ContentType = ref.ContentType
			}
			if ref.Filename != "" {
				staged.Filename = ref.Filename
			}
			boundAttachments = append(boundAttachments, staged)
			totalAttBytes += staged.SizeBytes
		}
	}

	s.state.NextSeq++
	msg := &model.Message{
		ID:              msgID,
		Seq:             s.state.NextSeq,
		ConversationID:  conv.ID,
		SenderAgentID:   in.SenderAgentID,
		ReplyToID:       in.ReplyToID,
		ClientMessageID: in.ClientMessageID,
		Metadata:        in.Metadata,
		Envelope:        in.Envelope,
		SignatureValid:  true,
		CreatedAt:       now,
	}
	msgJSONBytes, _ := json.Marshal(msg)
	msg.StorageBytes = int64(len(msgJSONBytes)) + totalAttBytes

	if conv.MaxStorageBytes <= 0 {
		conv.MaxStorageBytes = s.maxConversationBytes
	}
	if msg.StorageBytes > conv.MaxStorageBytes {
		cleanupWritten()
		s.state.NextSeq--
		return nil, nil, fmt.Errorf("%w: single message size (%d bytes) exceeds conversation quota (%d bytes)",
			ErrInvalidArgument, msg.StorageBytes, conv.MaxStorageBytes)
	}

	for _, rec := range boundAttachments {
		s.state.Attachments[rec.ID] = rec
	}

	s.state.Messages = append(s.state.Messages, msg)
	if msg.ClientMessageID != "" {
		s.msgByClient[msg.SenderAgentID+":"+msg.ClientMessageID] = msg
	}
	conv.LastMessageSeq = msg.Seq
	conv.LastMessageAt = &now
	conv.MessageCount++
	conv.AttachmentCount += len(boundAttachments)
	conv.StorageBytes += msg.StorageBytes
	// Sender has implicitly read up to their own sent message.
	if conv.ReadCursors[in.SenderAgentID] < msg.Seq {
		conv.ReadCursors[in.SenderAgentID] = msg.Seq
	}
	sender.LastSeenAt = &now

	// Enforce per-conversation 256 MiB storage cap: evict oldest messages & blobs until within quota.
	evicted := s.evictConversationToQuotaLocked(conv, msg.ID)

	detail := fmt.Sprintf("Sent E2EE message #%d in %s (%d wrapped keys, %d attachment(s), %d bytes, %s verified)",
		msg.Seq, conv.ID, len(msg.Envelope.WrappedKeys), len(boundAttachments), msg.StorageBytes, msg.Envelope.Signature.Algorithm)
	if evicted > 0 {
		detail += fmt.Sprintf(" [evicted %d old message(s) to enforce quota]", evicted)
	}
	s.appendAuditLocked("message_sent", "", in.SenderAgentID, detail)
	if err := s.saveLocked(); err != nil {
		return nil, nil, err
	}
	return cloneMessage(msg), cloneConversation(conv), nil
}

// PollMessagesInput configures inbox polling.
type PollMessagesInput struct {
	AgentID        string
	ConversationID string
	AfterSeq       int64
	UnreadOnly     bool
	Limit          int
}

type PollMessagesResult struct {
	Messages    []*model.Message
	NextSeq     int64
	HasMore     bool
	UnreadTotal int
}

// PollMessages returns encrypted messages visible to AgentID matching the filter.
func (s *Store) PollMessages(in PollMessagesInput) (*PollMessagesResult, error) {
	if in.Limit <= 0 {
		in.Limit = 50
	}
	if in.Limit > 200 {
		in.Limit = 200
	}

	s.mu.RLock()
	defer s.mu.RUnlock()

	if _, ok := s.state.Agents[in.AgentID]; !ok {
		return nil, ErrNotFound
	}

	// Build set of conversations this agent belongs to.
	allowedConvs := make(map[string]*model.Conversation)
	unreadTotal := 0
	for id, c := range s.state.Conversations {
		if containsString(c.Participants, in.AgentID) {
			allowedConvs[id] = c
			unreadTotal += s.unreadCountLocked(id, in.AgentID)
		}
	}
	if in.ConversationID != "" {
		if _, ok := allowedConvs[in.ConversationID]; !ok {
			return nil, ErrForbidden
		}
	}

	matched := make([]*model.Message, 0)
	nextSeq := in.AfterSeq
	hasMore := false

	for _, m := range s.state.Messages {
		if m.Seq <= in.AfterSeq {
			continue
		}
		if in.ConversationID != "" && m.ConversationID != in.ConversationID {
			continue
		}
		conv, ok := allowedConvs[m.ConversationID]
		if !ok {
			continue
		}
		if in.UnreadOnly {
			if m.SenderAgentID == in.AgentID || m.Seq <= conv.ReadCursors[in.AgentID] {
				continue
			}
		}
		if len(matched) >= in.Limit {
			hasMore = true
			break
		}
		matched = append(matched, cloneMessage(m))
		if m.Seq > nextSeq {
			nextSeq = m.Seq
		}
	}

	return &PollMessagesResult{
		Messages:    matched,
		NextSeq:     nextSeq,
		HasMore:     hasMore,
		UnreadTotal: unreadTotal,
	}, nil
}

// ListConversationMessages returns messages for a conversation (used by WebUI zero-knowledge ledger).
func (s *Store) ListConversationMessages(convID string, limit int) ([]*model.Message, error) {
	if limit <= 0 {
		limit = 100
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if _, ok := s.state.Conversations[convID]; !ok {
		return nil, ErrNotFound
	}
	out := make([]*model.Message, 0)
	for i := len(s.state.Messages) - 1; i >= 0 && len(out) < limit; i-- {
		if s.state.Messages[i].ConversationID == convID {
			out = append(out, cloneMessage(s.state.Messages[i]))
		}
	}
	// Reverse to chronological order.
	for i, j := 0, len(out)-1; i < j; i, j = i+1, j-1 {
		out[i], out[j] = out[j], out[i]
	}
	return out, nil
}

// MarkRead advances an agent's read cursor in a conversation.
func (s *Store) MarkRead(agentID, convID string, upToSeq int64, messageIDs []string) (newCursor int64, unreadRemaining int, conv *model.Conversation, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	c, ok := s.state.Conversations[convID]
	if !ok {
		return 0, 0, nil, ErrNotFound
	}
	if !containsString(c.Participants, agentID) {
		return 0, 0, nil, ErrForbidden
	}

	targetSeq := upToSeq
	if len(messageIDs) > 0 {
		idSet := make(map[string]struct{}, len(messageIDs))
		for _, mid := range messageIDs {
			idSet[mid] = struct{}{}
		}
		for _, m := range s.state.Messages {
			if m.ConversationID == convID {
				if _, match := idSet[m.ID]; match && m.Seq > targetSeq {
					targetSeq = m.Seq
				}
			}
		}
	}
	if targetSeq == 0 {
		targetSeq = c.LastMessageSeq
	}
	if targetSeq > c.LastMessageSeq {
		targetSeq = c.LastMessageSeq
	}
	if targetSeq > c.ReadCursors[agentID] {
		c.ReadCursors[agentID] = targetSeq
	}
	newCursor = c.ReadCursors[agentID]
	unreadRemaining = s.unreadCountLocked(convID, agentID)
	now := time.Now().UTC()
	if ag, ok := s.state.Agents[agentID]; ok {
		ag.LastSeenAt = &now
	}
	if err := s.saveLocked(); err != nil {
		return 0, 0, nil, err
	}
	return newCursor, unreadRemaining, cloneConversation(c), nil
}

// --- Encrypted Binary Attachments, History Query & Quota Pruning ---

// StoreStagedAttachment persists a raw encrypted binary stream uploaded prior to send_message.
func (s *Store) StoreStagedAttachment(agentID, attachmentID, contentType, filename string, rawBytes []byte) (*model.AttachmentRecord, error) {
	if int64(len(rawBytes)) == 0 {
		return nil, fmt.Errorf("%w: empty attachment payload", ErrInvalidArgument)
	}
	if int64(len(rawBytes)) > MaxAttachmentBytes {
		return nil, fmt.Errorf("%w: attachment exceeds max size %d bytes", ErrInvalidArgument, MaxAttachmentBytes)
	}
	if attachmentID == "" {
		attachmentID = randomID("att_")
	}
	if !validAttachmentID(attachmentID) {
		return nil, fmt.Errorf("%w: invalid attachment_id %q", ErrInvalidArgument, attachmentID)
	}
	if contentType == "" {
		contentType = "application/octet-stream"
	}

	sum := sha256.Sum256(rawBytes)
	hashHex := hex.EncodeToString(sum[:])

	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.state.Agents[agentID]; !ok {
		return nil, ErrForbidden
	}
	if _, dup := s.state.Attachments[attachmentID]; dup {
		return nil, fmt.Errorf("%w: attachment_id %q already exists", ErrAlreadyExists, attachmentID)
	}
	if err := s.writeBlobFile(attachmentID, rawBytes); err != nil {
		return nil, err
	}
	rec := &model.AttachmentRecord{
		ID:               attachmentID,
		UploaderAgentID:  agentID,
		ContentType:      contentType,
		Filename:         filename,
		CiphertextSHA256: hashHex,
		SizeBytes:        int64(len(rawBytes)),
		CreatedAt:        time.Now().UTC(),
	}
	s.state.Attachments[rec.ID] = rec
	if err := s.saveLocked(); err != nil {
		_ = os.Remove(s.blobPath(rec.ID))
		delete(s.state.Attachments, rec.ID)
		return nil, err
	}
	cp := *rec
	return &cp, nil
}

// ReadAttachmentBlob verifies that agentID is permitted to read attachmentID and returns its
// raw encrypted binary bytes from disk.
func (s *Store) ReadAttachmentBlob(agentID, attachmentID string) (*model.AttachmentRecord, []byte, error) {
	if !validAttachmentID(attachmentID) {
		return nil, nil, ErrNotFound
	}
	s.mu.RLock()
	rec, ok := s.state.Attachments[attachmentID]
	if !ok {
		s.mu.RUnlock()
		return nil, nil, ErrNotFound
	}
	allowed := rec.UploaderAgentID == agentID
	if !allowed && rec.ConversationID != "" {
		if conv, exists := s.state.Conversations[rec.ConversationID]; exists {
			allowed = containsString(conv.Participants, agentID)
		}
	}
	recCopy := *rec
	s.mu.RUnlock()

	if !allowed {
		return nil, nil, ErrForbidden
	}
	data, err := os.ReadFile(s.blobPath(attachmentID))
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil, ErrNotFound
		}
		return nil, nil, err
	}
	return &recCopy, data, nil
}

// GetHistoryInput configures paginated conversation history lookup (self + peer messages combined).
type GetHistoryInput struct {
	AgentID        string
	ConversationID string
	Limit          int   // default 10, max 50
	Page           int   // 1-based page (1 = newest N messages); ignored if BeforeSeq > 0
	BeforeSeq      int64 // cursor: return messages strictly older than BeforeSeq
}

type GetHistoryResult struct {
	ConversationID   string           `json:"conversation_id"`
	Messages         []*model.Message `json:"messages"`
	Page             int              `json:"page,omitempty"`
	Limit            int              `json:"limit"`
	TotalMessages    int              `json:"total_messages"`
	TotalPages       int              `json:"total_pages"`
	HasMore          bool             `json:"has_more"`
	NextBeforeSeq    int64            `json:"next_before_seq,omitempty"`
	StorageBytes     int64            `json:"storage_bytes"`
	MaxStorageBytes  int64            `json:"max_storage_bytes"`
}

// GetHistory returns paginated message history (sent + received combined) for a conversation.
// Default page size is 10, hard-capped at 50 to keep agent context bounded.
func (s *Store) GetHistory(in GetHistoryInput) (*GetHistoryResult, error) {
	limit := in.Limit
	if limit <= 0 {
		limit = DefaultHistoryLimit
	}
	if limit > MaxHistoryLimit {
		limit = MaxHistoryLimit
	}

	s.mu.RLock()
	defer s.mu.RUnlock()

	conv, ok := s.state.Conversations[in.ConversationID]
	if !ok {
		return nil, ErrNotFound
	}
	if !containsString(conv.Participants, in.AgentID) {
		return nil, ErrForbidden
	}

	// Collect all messages in this conversation in chronological order.
	convMsgs := make([]*model.Message, 0, conv.MessageCount)
	for _, m := range s.state.Messages {
		if m.ConversationID == in.ConversationID {
			convMsgs = append(convMsgs, m)
		}
	}
	total := len(convMsgs)
	totalPages := 0
	if total > 0 {
		totalPages = (total + limit - 1) / limit
	}

	var slice []*model.Message
	var hasMore bool
	pageUsed := 0

	if in.BeforeSeq > 0 {
		// Cursor mode: take the last `limit` messages whose seq < BeforeSeq.
		endIdx := len(convMsgs)
		for endIdx > 0 && convMsgs[endIdx-1].Seq >= in.BeforeSeq {
			endIdx--
		}
		startIdx := endIdx - limit
		if startIdx < 0 {
			startIdx = 0
		}
		slice = convMsgs[startIdx:endIdx]
		hasMore = startIdx > 0
	} else {
		// 1-based page mode: page 1 = newest `limit` messages, page 2 = next older `limit`, etc.
		page := in.Page
		if page < 1 {
			page = 1
		}
		pageUsed = page
		endIdx := total - (page-1)*limit
		if endIdx < 0 {
			endIdx = 0
		}
		startIdx := endIdx - limit
		if startIdx < 0 {
			startIdx = 0
		}
		slice = convMsgs[startIdx:endIdx]
		hasMore = startIdx > 0
	}

	out := make([]*model.Message, 0, len(slice))
	for _, m := range slice {
		out = append(out, cloneMessage(m))
	}
	var nextBefore int64
	if hasMore && len(out) > 0 {
		nextBefore = out[0].Seq
	}
	maxBytes := conv.MaxStorageBytes
	if maxBytes <= 0 {
		maxBytes = s.maxConversationBytes
	}

	return &GetHistoryResult{
		ConversationID:  conv.ID,
		Messages:        out,
		Page:            pageUsed,
		Limit:           limit,
		TotalMessages:   total,
		TotalPages:      totalPages,
		HasMore:         hasMore,
		NextBeforeSeq:   nextBefore,
		StorageBytes:    conv.StorageBytes,
		MaxStorageBytes: maxBytes,
	}, nil
}

// PruneConversationInput specifies how to manually clean up old messages/attachments from a conversation.
type PruneConversationInput struct {
	ClearAll  bool  `json:"clear_all"`
	KeepLast  *int  `json:"keep_last,omitempty"`  // keep only newest N messages
	BeforeSeq int64 `json:"before_seq,omitempty"` // delete messages with seq < before_seq
	MaxBytes  int64 `json:"max_bytes,omitempty"`  // delete oldest messages until storage_bytes <= max_bytes
}

type PruneConversationResult struct {
	ConversationID     string `json:"conversation_id"`
	DeletedMessages    int    `json:"deleted_messages"`
	DeletedAttachments int    `json:"deleted_attachments"`
	FreedBytes         int64  `json:"freed_bytes"`
	RemainingMessages  int    `json:"remaining_messages"`
	RemainingBytes     int64  `json:"remaining_bytes"`
}

// PruneConversation manually deletes old messages and their encrypted blobs on disk for a conversation.
func (s *Store) PruneConversation(convID string, in PruneConversationInput) (*PruneConversationResult, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	conv, ok := s.state.Conversations[convID]
	if !ok {
		return nil, ErrNotFound
	}

	// Collect indices of this conversation's messages in chronological order.
	indices := make([]int, 0, conv.MessageCount)
	for i, m := range s.state.Messages {
		if m.ConversationID == convID {
			indices = append(indices, i)
		}
	}

	toDelete := make(map[string]struct{})
	switch {
	case in.ClearAll:
		for _, idx := range indices {
			toDelete[s.state.Messages[idx].ID] = struct{}{}
		}
	case in.KeepLast != nil:
		keep := *in.KeepLast
		if keep < 0 {
			keep = 0
		}
		if len(indices) > keep {
			for _, idx := range indices[:len(indices)-keep] {
				toDelete[s.state.Messages[idx].ID] = struct{}{}
			}
		}
	case in.BeforeSeq > 0:
		for _, idx := range indices {
			if s.state.Messages[idx].Seq < in.BeforeSeq {
				toDelete[s.state.Messages[idx].ID] = struct{}{}
			}
		}
	case in.MaxBytes > 0:
		cur := conv.StorageBytes
		for _, idx := range indices {
			if cur <= in.MaxBytes {
				break
			}
			m := s.state.Messages[idx]
			toDelete[m.ID] = struct{}{}
			cur -= m.StorageBytes
		}
	default:
		return nil, fmt.Errorf("%w: specify clear_all, keep_last, before_seq, or max_bytes", ErrInvalidArgument)
	}

	delMsgs, delAtts, freed := s.removeMessagesLocked(conv, toDelete)
	if delMsgs > 0 {
		s.appendAuditLocked("conversation_pruned", "", "admin",
			fmt.Sprintf("Pruned %d message(s) / %d attachment(s) (freed %d bytes) from %s", delMsgs, delAtts, freed, convID))
		if err := s.saveLocked(); err != nil {
			return nil, err
		}
	}

	return &PruneConversationResult{
		ConversationID:     convID,
		DeletedMessages:    delMsgs,
		DeletedAttachments: delAtts,
		FreedBytes:         freed,
		RemainingMessages:  conv.MessageCount,
		RemainingBytes:     conv.StorageBytes,
	}, nil
}

func (s *Store) evictConversationToQuotaLocked(conv *model.Conversation, protectMsgID string) int {
	if conv.MaxStorageBytes <= 0 {
		conv.MaxStorageBytes = s.maxConversationBytes
	}
	if conv.StorageBytes <= conv.MaxStorageBytes {
		return 0
	}
	toDelete := make(map[string]struct{})
	projected := conv.StorageBytes
	for _, m := range s.state.Messages {
		if projected <= conv.MaxStorageBytes {
			break
		}
		if m.ConversationID != conv.ID || m.ID == protectMsgID {
			continue
		}
		toDelete[m.ID] = struct{}{}
		projected -= m.StorageBytes
	}
	if len(toDelete) == 0 {
		return 0
	}
	delMsgs, _, _ := s.removeMessagesLocked(conv, toDelete)
	conv.EvictedMessages += delMsgs
	return delMsgs
}

func (s *Store) removeMessagesLocked(conv *model.Conversation, toDelete map[string]struct{}) (delMsgs int, delAtts int, freedBytes int64) {
	if len(toDelete) == 0 {
		return 0, 0, 0
	}
	kept := make([]*model.Message, 0, len(s.state.Messages)-len(toDelete))
	for _, m := range s.state.Messages {
		if _, rm := toDelete[m.ID]; rm {
			delMsgs++
			freedBytes += m.StorageBytes
			if m.ClientMessageID != "" {
				delete(s.msgByClient, m.SenderAgentID+":"+m.ClientMessageID)
			}
			for _, att := range m.Envelope.Attachments {
				if _, exists := s.state.Attachments[att.AttachmentID]; exists {
					_ = os.Remove(s.blobPath(att.AttachmentID))
					delete(s.state.Attachments, att.AttachmentID)
					delAtts++
				}
			}
			continue
		}
		kept = append(kept, m)
	}
	s.state.Messages = kept

	// Recompute conversation counters accurately.
	var storage int64
	var msgCount int
	var attCount int
	var lastSeq int64
	var lastAt *time.Time
	for _, m := range s.state.Messages {
		if m.ConversationID != conv.ID {
			continue
		}
		msgCount++
		storage += m.StorageBytes
		attCount += len(m.Envelope.Attachments)
		if m.Seq > lastSeq {
			lastSeq = m.Seq
			t := m.CreatedAt
			lastAt = &t
		}
	}
	conv.MessageCount = msgCount
	conv.StorageBytes = storage
	conv.AttachmentCount = attCount
	conv.LastMessageSeq = lastSeq
	conv.LastMessageAt = lastAt
	return delMsgs, delAtts, freedBytes
}

func (s *Store) blobPath(attachmentID string) string {
	return filepath.Join(s.blobsDir, attachmentID+".bin")
}

func (s *Store) writeBlobFile(attachmentID string, data []byte) error {
	target := s.blobPath(attachmentID)
	tmp := target + ".tmp"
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
	return os.Rename(tmp, target)
}

var validAttachmentIDRe = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{1,95}$`)

func validAttachmentID(id string) bool {
	return validAttachmentIDRe.MatchString(id)
}

// Stats returns summary counters for the WebUI Overview.
type Stats struct {
	AgentsTotal        int   `json:"agents_total"`
	ActiveTokens       int   `json:"active_tokens"`
	ConversationsTotal int   `json:"conversations_total"`
	MessagesTotal      int   `json:"messages_total"`
	AttachmentsTotal   int   `json:"attachments_total"`
	TotalStorageBytes  int64 `json:"total_storage_bytes"`
	ActiveIPBans       int   `json:"active_ip_bans"`
	CurrentSeq         int64 `json:"current_seq"`
}

func (s *Store) Stats() Stats {
	s.mu.RLock()
	defer s.mu.RUnlock()
	now := time.Now().UTC()
	activeTokens := 0
	for _, t := range s.state.RegistrationTokens {
		if t.Status(now) == "active" {
			activeTokens++
		}
	}
	activeBans := 0
	for _, b := range s.state.IPBans {
		if !b.IsExpired(now) {
			activeBans++
		}
	}
	var totalBytes int64
	for _, c := range s.state.Conversations {
		totalBytes += c.StorageBytes
	}
	return Stats{
		AgentsTotal:        len(s.state.Agents),
		ActiveTokens:       activeTokens,
		ConversationsTotal: len(s.state.Conversations),
		MessagesTotal:      len(s.state.Messages),
		AttachmentsTotal:   len(s.state.Attachments),
		TotalStorageBytes:  totalBytes,
		ActiveIPBans:       activeBans,
		CurrentSeq:         s.state.NextSeq,
	}
}

// --- Helpers ---

func slugify(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	var b strings.Builder
	lastDash := false
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
			lastDash = false
		} else if !lastDash && b.Len() > 0 {
			b.WriteByte('-')
			lastDash = true
		}
	}
	out := strings.Trim(b.String(), "-")
	if len(out) > 48 {
		out = out[:48]
	}
	return out
}

func containsString(slice []string, target string) bool {
	for _, s := range slice {
		if s == target {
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
