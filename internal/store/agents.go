package store

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/shxxyz/agent-switchboard/internal/events"
	"github.com/shxxyz/agent-switchboard/internal/model"
	"github.com/shxxyz/agent-switchboard/internal/pqc"
)

// --- Registration / auth tokens ---
//
// The WebUI only mints tokens. Keys are always generated and uploaded by the agent itself.
// A token binds permanently to the first id that registers with it; the same token may then
// be re-used to append more public keys, but never to rename the account.

func (s *Store) CreateRegistrationToken(label, suggestedID string, ttlSeconds int) (*model.RegistrationTokenView, string, error) {
	label = strings.TrimSpace(label)
	if label == "" {
		label = "Agent Auth Token"
	}
	suggestedID = strings.TrimSpace(suggestedID)
	if suggestedID != "" && !validIDRe.MatchString(suggestedID) {
		return nil, "", fmt.Errorf("%w: suggested_id must match ^[a-z0-9][a-z0-9._-]{1,62}$", ErrInvalidArgument)
	}

	raw := RandomToken("sb_tok_", 28)
	now := time.Now().UTC()
	var exp *time.Time
	if ttlSeconds > 0 {
		t := now.Add(time.Duration(ttlSeconds) * time.Second)
		exp = &t
	}
	tok := &model.RegistrationToken{
		ID:          randomID("tok_"),
		Label:       label,
		SuggestedID: suggestedID,
		TokenHash:   HashToken(raw),
		TokenPrefix: raw[:15] + "…",
		ExpiresAt:   exp,
		CreatedAt:   now,
	}

	s.mu.Lock()
	s.state.RegistrationTokens[tok.ID] = tok
	s.changed("token", tok.ID, tok)
	s.regByToken[tok.TokenHash] = tok.ID
	s.appendAuditLocked("token_created", "", "admin", fmt.Sprintf("Created auth token %s (%s)", tok.ID, label))
	err := s.saveLocked()
	s.mu.Unlock()
	if err != nil {
		return nil, "", err
	}
	view := regTokenToView(tok, now)
	return &view, raw, nil
}

func (s *Store) ListRegistrationTokens() []model.RegistrationTokenView {
	s.mu.RLock()
	defer s.mu.RUnlock()
	now := time.Now().UTC()
	out := make([]model.RegistrationTokenView, 0, len(s.state.RegistrationTokens))
	for _, t := range s.state.RegistrationTokens {
		out = append(out, regTokenToView(t, now))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
	return out
}

// RevokeRegistrationToken disables a token and, if it is bound, immediately locks the account out.
func (s *Store) RevokeRegistrationToken(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	tok, ok := s.state.RegistrationTokens[id]
	if !ok {
		return ErrNotFound
	}
	tok.Revoked = true
	s.changed("token", id, tok)
	s.detachBoundTokenLocked(tok)
	s.appendAuditLocked("token_revoked", "", "admin", "Revoked token "+id)
	return s.saveLocked()
}

func (s *Store) DeleteRegistrationToken(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	tok, ok := s.state.RegistrationTokens[id]
	if !ok {
		return ErrNotFound
	}
	s.detachBoundTokenLocked(tok)
	delete(s.regByToken, tok.TokenHash)
	delete(s.state.RegistrationTokens, id)
	s.changed("token", id, nil)
	return s.saveLocked()
}

func (s *Store) detachBoundTokenLocked(tok *model.RegistrationToken) {
	if tok.BoundID == "" {
		return
	}
	if ag, ok := s.state.Agents[tok.BoundID]; ok && ag.TokenHash == tok.TokenHash {
		delete(s.agentByToken, ag.TokenHash)
		ag.TokenHash = ""
		ag.TokenPrefix = "(revoked)"
		s.changed("agent", ag.ID, ag)
	}
}

func (s *Store) ValidateRegistrationToken(raw string) (*model.RegistrationToken, error) {
	if raw == "" {
		return nil, ErrInvalidToken
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	id, ok := s.regByToken[HashToken(raw)]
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
		ID:          t.ID,
		Label:       t.Label,
		SuggestedID: t.SuggestedID,
		TokenPrefix: t.TokenPrefix,
		Status:      t.Status(now),
		BoundID:     t.BoundID,
		BoundAt:     t.BoundAt,
		ExpiresAt:   t.ExpiresAt,
		Revoked:     t.Revoked,
		CreatedAt:   t.CreatedAt,
	}
}

// --- Agent registration ---

type RegisterAgentInput struct {
	Token        string
	ID           string // required on first registration, omitted when appending keys
	Description  string
	Capabilities []string
	PublicKeys   []pqc.PublicKeyBundle
}

type RegisterAgentResult struct {
	Agent      *model.Agent
	AddedKeys  []model.PublicKeyRecord
	IsNewAgent bool
}

func (r *RegisterAgentResult) DuplicateKeys() int {
	if r.Agent == nil {
		return 0
	}
	if r.IsNewAgent {
		return 0
	}
	return len(r.Agent.PublicKeys) - len(r.AddedKeys)
}

// RegisterAgent creates an account on first use of a token, or appends keys on later calls.
func (s *Store) RegisterAgent(in RegisterAgentInput) (*RegisterAgentResult, error) {
	if in.Token == "" {
		return nil, fmt.Errorf("%w: token is required", ErrInvalidToken)
	}
	if len(in.PublicKeys) == 0 {
		return nil, fmt.Errorf("%w: at least one public key bundle is required", ErrInvalidArgument)
	}

	now := time.Now().UTC()
	validated := make([]model.PublicKeyRecord, 0, len(in.PublicKeys))
	seen := make(map[string]struct{}, len(in.PublicKeys))
	for i := range in.PublicKeys {
		kb := in.PublicKeys[i]
		keyID, err := pqc.ValidatePublicKeyBundle(&kb)
		if err != nil {
			return nil, fmt.Errorf("%w: public_keys[%d]: %v", ErrInvalidArgument, i, err)
		}
		if _, dup := seen[keyID]; dup {
			continue
		}
		seen[keyID] = struct{}{}
		validated = append(validated, model.PublicKeyRecord{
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

	tokHash := HashToken(in.Token)
	regID, ok := s.regByToken[tokHash]
	if !ok {
		return nil, ErrInvalidToken
	}
	regTok := s.state.RegistrationTokens[regID]
	if regTok == nil || regTok.Revoked {
		return nil, ErrInvalidToken
	}

	// Case A — token already bound: append keys, id is immutable.
	if regTok.BoundID != "" {
		ag, ok := s.state.Agents[regTok.BoundID]
		if !ok || ag.Disabled {
			return nil, fmt.Errorf("%w: bound account %q is unavailable", ErrForbidden, regTok.BoundID)
		}
		if reqID := strings.TrimSpace(in.ID); reqID != "" && reqID != ag.ID {
			return nil, fmt.Errorf("%w: account id is locked to %q (omit id when adding keys)", ErrIDImmutable, ag.ID)
		}

		active := make(map[string]struct{}, len(ag.PublicKeys))
		for _, k := range ag.PublicKeys {
			if k.IsActive() {
				active[k.KeyID] = struct{}{}
			}
		}
		added := make([]model.PublicKeyRecord, 0, len(validated))
		for _, k := range validated {
			if _, dup := active[k.KeyID]; dup {
				continue
			}
			ag.PublicKeys = append(ag.PublicKeys, k)
			added = append(added, k)
		}
		ag.UpdatedAt = now
		ag.LastSeenAt = &now
		s.changed("agent", ag.ID, ag)
		if len(added) > 0 {
			for _, key := range added {
				s.queueWebhook(events.AgentKeyUpdated(ag.ID, "added", key.KeyID, now))
			}
			s.appendAuditLocked("agent_keys_added", "", ag.ID,
				fmt.Sprintf("Appended %d public key(s) to %q", len(added), ag.ID))
			if err := s.saveLocked(); err != nil {
				return nil, err
			}
		}
		return &RegisterAgentResult{Agent: cloneAgent(ag), AddedKeys: added}, nil
	}

	// Case B — first registration: create account and bind the token permanently.
	if regTok.ExpiresAt != nil && now.After(*regTok.ExpiresAt) {
		return nil, fmt.Errorf("%w: registration token expired", ErrInvalidToken)
	}
	id := strings.TrimSpace(in.ID)
	if id == "" {
		id = regTok.SuggestedID
	}
	if id == "" {
		return nil, fmt.Errorf("%w: id is required for initial registration", ErrInvalidArgument)
	}
	if !validIDRe.MatchString(id) {
		return nil, fmt.Errorf("%w: id %q must match ^[a-z0-9][a-z0-9._-]{1,62}$ (lowercase slug)", ErrInvalidArgument, id)
	}
	if _, exists := s.state.Agents[id]; exists {
		return nil, fmt.Errorf("%w: id %q is already registered", ErrAlreadyExists, id)
	}

	caps := in.Capabilities
	if len(caps) == 0 {
		caps = []string{"mcp", "poll", "wss"}
	}
	ag := &model.Agent{
		ID:            id,
		Description:   strings.TrimSpace(in.Description),
		Capabilities:  caps,
		PublicKeys:    validated,
		TokenHash:     tokHash,
		TokenPrefix:   regTok.TokenPrefix,
		CreatedAt:     now,
		UpdatedAt:     now,
		LastSeenAt:    &now,
		RegisteredVia: regTok.ID,
	}
	s.state.Agents[id] = ag
	s.agentByToken[tokHash] = id
	regTok.BoundID = id
	regTok.BoundAt = &now
	s.changed("token", regTok.ID, regTok)
	s.changed("agent", ag.ID, ag)

	s.queueWebhook(events.AgentRegistered(ag))
	s.appendAuditLocked("agent_registered", "", id,
		fmt.Sprintf("Registered %q with %d key(s); token %s bound", id, len(validated), regTok.ID))
	if err := s.saveLocked(); err != nil {
		return nil, err
	}
	return &RegisterAgentResult{Agent: cloneAgent(ag), AddedKeys: validated, IsNewAgent: true}, nil
}

// AuthenticateAgent resolves a bound token to an active account.
func (s *Store) AuthenticateAgent(raw string) (*model.Agent, error) {
	if raw == "" {
		return nil, ErrInvalidToken
	}
	h := HashToken(raw)
	s.mu.RLock()
	id, ok := s.agentByToken[h]
	if !ok {
		s.mu.RUnlock()
		return nil, ErrInvalidToken
	}
	ag := s.state.Agents[id]
	if ag == nil || ag.Disabled {
		s.mu.RUnlock()
		return nil, ErrInvalidToken
	}
	cp := cloneAgent(ag)
	s.mu.RUnlock()
	return cp, nil
}

func (s *Store) TouchAgentSeen(id string) {
	now := time.Now().UTC()
	s.mu.Lock()
	if ag, ok := s.state.Agents[id]; ok {
		ag.LastSeenAt = &now
		s.changed("agent", ag.ID, ag)
	}
	s.mu.Unlock()
}

func (s *Store) GetAgent(id string) (*model.Agent, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	ag, ok := s.state.Agents[id]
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
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.Before(out[j].CreatedAt) })
	return out
}

func (s *Store) AddAgentKey(id string, kb pqc.PublicKeyBundle) (*model.PublicKeyRecord, error) {
	keyID, err := pqc.ValidatePublicKeyBundle(&kb)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidArgument, err)
	}
	now := time.Now().UTC()

	s.mu.Lock()
	defer s.mu.Unlock()
	ag, ok := s.state.Agents[id]
	if !ok {
		return nil, ErrNotFound
	}
	for _, k := range ag.PublicKeys {
		if k.KeyID == keyID && k.IsActive() {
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
	s.changed("agent", ag.ID, ag)
	s.queueWebhook(events.AgentKeyUpdated(id, "added", keyID, now))
	s.appendAuditLocked("agent_key_added", "", id, "Added public key "+keyID)
	if err := s.saveLocked(); err != nil {
		return nil, err
	}
	return &rec, nil
}

func (s *Store) RevokeAgentKey(id, keyID string) error {
	now := time.Now().UTC()
	s.mu.Lock()
	defer s.mu.Unlock()
	ag, ok := s.state.Agents[id]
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
	s.changed("agent", ag.ID, ag)
	s.queueWebhook(events.AgentKeyUpdated(id, "revoked", keyID, now))
	s.appendAuditLocked("agent_key_revoked", "", id, "Revoked public key "+keyID)
	return s.saveLocked()
}

func (s *Store) SetAgentDisabled(id string, disabled bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	ag, ok := s.state.Agents[id]
	if !ok {
		return ErrNotFound
	}
	ag.Disabled = disabled
	s.changed("agent", id, ag)
	ag.UpdatedAt = time.Now().UTC()
	action := "enabled"
	if disabled {
		action = "disabled"
	}
	s.appendAuditLocked("agent_"+action, "", "admin", fmt.Sprintf("Account %s %s", id, action))
	return s.saveLocked()
}

// RotateAgentToken issues a fresh token for an existing account and retires the previous one.
func (s *Store) RotateAgentToken(id string) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	ag, ok := s.state.Agents[id]
	if !ok {
		return "", ErrNotFound
	}

	if ag.TokenHash != "" {
		delete(s.agentByToken, ag.TokenHash)
		if oldRegID, exists := s.regByToken[ag.TokenHash]; exists {
			if oldTok, ok := s.state.RegistrationTokens[oldRegID]; ok {
				oldTok.Revoked = true
				s.changed("token", oldRegID, oldTok)
			}
		}
	}
	raw := RandomToken("sb_tok_", 28)
	h := HashToken(raw)
	now := time.Now().UTC()
	ag.TokenHash = h
	ag.TokenPrefix = raw[:15] + "…"
	ag.UpdatedAt = now
	s.changed("agent", ag.ID, ag)
	s.agentByToken[h] = id

	tok := &model.RegistrationToken{
		ID:          randomID("tok_"),
		Label:       id + " (rotated)",
		SuggestedID: id,
		TokenHash:   h,
		TokenPrefix: ag.TokenPrefix,
		BoundID:     id,
		BoundAt:     &now,
		CreatedAt:   now,
	}
	s.state.RegistrationTokens[tok.ID] = tok
	s.changed("token", tok.ID, tok)
	s.regByToken[h] = tok.ID
	ag.RegisteredVia = tok.ID

	s.appendAuditLocked("agent_token_rotated", "", "admin", "Rotated token for "+id)
	if err := s.saveLocked(); err != nil {
		return "", err
	}
	return raw, nil
}

// DeleteAgent removes an account together with its bound token.
func (s *Store) DeleteAgent(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	ag, ok := s.state.Agents[id]
	if !ok {
		return ErrNotFound
	}
	if ag.TokenHash != "" {
		delete(s.agentByToken, ag.TokenHash)
		if regID, exists := s.regByToken[ag.TokenHash]; exists {
			delete(s.regByToken, ag.TokenHash)
			delete(s.state.RegistrationTokens, regID)
			s.changed("token", regID, nil)
		}
	}
	for _, key := range ag.PublicKeys {
		s.changed("historical_key", id+"|"+key.KeyID, key)
	}
	delete(s.state.Agents, id)
	s.changed("agent", id, nil)
	s.appendAuditLocked("agent_deleted", "", "admin", "Deleted account "+id)
	return s.saveLocked()
}

// GetSigningKey returns a public key for verifying an existing envelope, including revoked keys.
func (s *Store) GetSigningKey(id, keyID string) (model.PublicKeyRecord, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if ag := s.state.Agents[id]; ag != nil {
		for _, key := range ag.PublicKeys {
			if key.KeyID == keyID {
				return key, nil
			}
		}
	}
	var raw []byte
	err := s.db.QueryRow("SELECT body FROM records WHERE kind='historical_key' AND id=?", id+"|"+keyID).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return model.PublicKeyRecord{}, ErrNotFound
	}
	if err != nil {
		return model.PublicKeyRecord{}, err
	}
	var key model.PublicKeyRecord
	err = json.Unmarshal(raw, &key)
	return key, err
}

// --- Attachments (encrypted binary blobs) ---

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
	if err := os.Rename(tmp, target); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	dir, err := os.Open(s.blobsDir)
	if err == nil {
		defer dir.Close()
		err = dir.Sync()
	}
	if err != nil {
		_ = os.Remove(target)
	}
	return err
}

func (s *Store) StoreStagedAttachment(id, attachmentID, contentType, filename string, raw []byte) (*model.AttachmentRecord, error) {
	if len(raw) == 0 {
		return nil, fmt.Errorf("%w: empty attachment payload", ErrInvalidArgument)
	}
	if int64(len(raw)) > MaxAttachmentBytes {
		return nil, fmt.Errorf("%w: attachment exceeds %d bytes", ErrInvalidArgument, MaxAttachmentBytes)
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

	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.state.Agents[id]; !ok {
		return nil, ErrForbidden
	}
	if _, dup := s.state.Attachments[attachmentID]; dup {
		return nil, fmt.Errorf("%w: attachment_id %q already exists", ErrAlreadyExists, attachmentID)
	}
	if err := s.writeBlobFile(attachmentID, raw); err != nil {
		return nil, err
	}
	rec := &model.AttachmentRecord{
		ID:               attachmentID,
		UploaderID:       id,
		ContentType:      contentType,
		Filename:         filename,
		CiphertextSHA256: hexEncode(sha256Sum(raw)),
		SizeBytes:        int64(len(raw)),
		CreatedAt:        time.Now().UTC(),
	}
	s.state.Attachments[rec.ID] = rec
	s.changed("attachment", rec.ID, rec)
	if err := s.saveLocked(); err != nil {
		_ = os.Remove(s.blobPath(rec.ID))
		delete(s.state.Attachments, rec.ID)
		return nil, err
	}
	cp := *rec
	return &cp, nil
}

func (s *Store) ReadAttachmentBlob(id, attachmentID string) (*model.AttachmentRecord, []byte, error) {
	if !validAttachmentID(attachmentID) {
		return nil, nil, ErrNotFound
	}
	s.mu.RLock()
	rec, ok := s.state.Attachments[attachmentID]
	if !ok {
		s.mu.RUnlock()
		return nil, nil, ErrNotFound
	}
	allowed := rec.UploaderID == id
	if !allowed && rec.ConversationID != "" {
		if conv, exists := s.state.Conversations[rec.ConversationID]; exists {
			allowed = containsString(conv.Participants, id)
		}
	}
	cp := *rec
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
	return &cp, data, nil
}
