package service

import (
	"context"
	"fmt"
	"time"

	"github.com/shxxyz/agent-switchboard/internal/events"
	"github.com/shxxyz/agent-switchboard/internal/model"
	"github.com/shxxyz/agent-switchboard/internal/pqc"
	"github.com/shxxyz/agent-switchboard/internal/store"
)

// WSStatusProvider checks whether an account currently has an active WebSocket connection.
type WSStatusProvider interface {
	IsAgentConnected(id string) bool
}

// Switchboard implements all core agent messaging operations shared across MCP, REST HTTP, and WS.
type Switchboard struct {
	st  *store.Store
	bus *events.Bus
	ws  WSStatusProvider
}

func New(st *store.Store, bus *events.Bus, wsStatus WSStatusProvider) *Switchboard {
	return &Switchboard{st: st, bus: bus, ws: wsStatus}
}

func (sb *Switchboard) isWSConnected(id string) bool {
	if sb.ws == nil {
		return false
	}
	return sb.ws.IsAgentConnected(id)
}

// RegisterResult is returned after initial registration or subsequent key append.
type RegisterResult struct {
	Action      string                  `json:"action"` // "registered" | "keys_added"
	ID          string                  `json:"id"`
	TokenBound  bool                    `json:"token_bound"`
	TokenPrefix string                  `json:"token_prefix"`
	AddedKeys   []model.PublicKeyRecord `json:"added_keys"`
	PublicKeys  []model.PublicKeyRecord `json:"public_keys"`
	Endpoints   EndpointsInfo           `json:"endpoints"`
	CryptoSpec  CryptoSpecInfo          `json:"crypto_spec"`
	Notice      string                  `json:"notice"`
}

type EndpointsInfo struct {
	MCP         string `json:"mcp"`
	HTTPInbox   string `json:"http_inbox"`
	HTTPPoll    string `json:"http_poll"`
	HTTPHistory string `json:"http_history"`
	HTTPRead    string `json:"http_mark_read"`
	Attachments string `json:"attachments_binary"`
	WebSocket   string `json:"websocket_events"`
}

type CryptoSpecInfo struct {
	EnvelopeVersion     string   `json:"envelope_version"`
	SymmetricCipher     string   `json:"symmetric_cipher"`
	SupportedKEMs       []string `json:"supported_kems"`
	SupportedSignatures []string `json:"supported_signatures"`
}

func DefaultCryptoSpec() CryptoSpecInfo {
	return CryptoSpecInfo{
		EnvelopeVersion:     pqc.EnvelopeVersion,
		SymmetricCipher:     pqc.CipherAES256GCM,
		SupportedKEMs:       []string{pqc.KEMAlgMLKEM768X25519, pqc.KEMAlgMLKEM1024P384},
		SupportedSignatures: []string{pqc.SigAlgMLDSA44Ed25519, pqc.SigAlgMLDSA65Ed25519, pqc.SigAlgMLDSA87Ed25519},
	}
}

func DefaultEndpoints(baseHTTP, baseWS string) EndpointsInfo {
	return EndpointsInfo{
		MCP:         baseHTTP + "/mcp",
		HTTPInbox:   baseHTTP + "/api/v1/inbox/send",
		HTTPPoll:    baseHTTP + "/api/v1/inbox/poll",
		HTTPHistory: baseHTTP + "/api/v1/history",
		HTTPRead:    baseHTTP + "/api/v1/messages/read",
		Attachments: baseHTTP + "/api/v1/attachments",
		WebSocket:   baseWS + "/api/v1/ws",
	}
}

// RegisterAgent registers a new account using a WebUI-issued token + lowercase slug id + self-generated PQC public keys,
// OR appends additional public keys to the already-bound account when called again (id omitted/immutable).
func (sb *Switchboard) RegisterAgent(in store.RegisterAgentInput, baseHTTP, baseWS string) (*RegisterResult, error) {
	res, err := sb.st.RegisterAgent(in)
	if err != nil {
		return nil, err
	}
	ag := res.Agent

	allAgents := sb.st.ListAgents()
	ids := make([]string, 0, len(allAgents))
	for _, a := range allAgents {
		ids = append(ids, a.ID)
	}

	action := "registered"
	notice := "Registration succeeded. Your token is permanently bound to this id (immutable). Use the same token to authenticate send_message, poll_messages, get_history, mark_read, and WSS calls. You may call register_agent again (omitting id) to append additional public keys."
	if res.IsNewAgent {
		sb.bus.PublishToAgents(ids, events.Event{
			Type:      "agent.registered",
			ID:        ag.ID,
			Timestamp: ag.CreatedAt,
			Payload: map[string]any{
				"id":        ag.ID,
				"key_count": len(ag.PublicKeys),
			},
		})
	} else {
		action = "keys_added"
		notice = "Additional public key(s) appended to your bound account. Account id remains unchanged."
		for _, k := range res.AddedKeys {
			sb.broadcastKeyEvent(ag.ID, "added", k.KeyID)
		}
	}

	return &RegisterResult{
		Action:      action,
		ID:          ag.ID,
		TokenBound:  true,
		TokenPrefix: ag.TokenPrefix,
		AddedKeys:   res.AddedKeys,
		PublicKeys:  ag.PublicKeys,
		Endpoints:   DefaultEndpoints(baseHTTP, baseWS),
		CryptoSpec:  DefaultCryptoSpec(),
		Notice:      notice,
	}, nil
}

// SendResult summarizes a persisted E2EE message.
type SendResult struct {
	MessageID         string    `json:"message_id"`
	Seq               int64     `json:"seq"`
	ConversationID    string    `json:"conversation_id"`
	ConversationType  string    `json:"conversation_type"`
	DeliveredTo       []string  `json:"delivered_to"`
	WrappedKeyCount   int       `json:"wrapped_key_count"`
	AttachmentCount   int       `json:"attachment_count"`
	StorageBytes      int64     `json:"storage_bytes"`
	ConvStorageBytes  int64     `json:"conversation_storage_bytes"`
	ConvMaxBytes      int64     `json:"conversation_max_bytes"`
	SignatureVerified bool      `json:"signature_verified"`
	CreatedAt         time.Time `json:"created_at"`
}

// SendMessage validates, verifies the hybrid PQC signature, stores, and broadcasts a new message.
func (sb *Switchboard) SendMessage(in store.SendMessageInput) (*SendResult, error) {
	msg, conv, err := sb.st.SendMessage(in)
	if err != nil {
		return nil, err
	}

	sb.bus.PublishToAgents(conv.Participants, events.Event{
		Type:           "message.created",
		Seq:            msg.Seq,
		ConversationID: conv.ID,
		ID:             msg.SenderID,
		Timestamp:      msg.CreatedAt,
		Payload:        msg,
	})

	recipients := make([]string, 0, len(conv.Participants))
	for _, p := range conv.Participants {
		if p != msg.SenderID {
			recipients = append(recipients, p)
		}
	}

	return &SendResult{
		MessageID:         msg.ID,
		Seq:               msg.Seq,
		ConversationID:    conv.ID,
		ConversationType:  conv.Type,
		DeliveredTo:       recipients,
		WrappedKeyCount:   len(msg.Envelope.WrappedKeys),
		AttachmentCount:   len(msg.Envelope.Attachments),
		StorageBytes:      msg.StorageBytes,
		ConvStorageBytes:  conv.StorageBytes,
		ConvMaxBytes:      conv.MaxStorageBytes,
		SignatureVerified: msg.SignatureValid,
		CreatedAt:         msg.CreatedAt,
	}, nil
}

// GetHistory returns paginated conversation history (both sent and received messages combined).
func (sb *Switchboard) GetHistory(in store.GetHistoryInput) (*store.GetHistoryResult, error) {
	sb.st.TouchAgentSeen(in.ID)
	return sb.st.GetHistory(in)
}

// UploadAttachment stores a raw encrypted binary attachment stream staged for send_message.
func (sb *Switchboard) UploadAttachment(id, attachmentID, contentType, filename string, rawBytes []byte) (*model.AttachmentRecord, error) {
	sb.st.TouchAgentSeen(id)
	return sb.st.StoreStagedAttachment(id, attachmentID, contentType, filename, rawBytes)
}

// DownloadAttachment returns an encrypted binary attachment stream if id is authorized.
func (sb *Switchboard) DownloadAttachment(id, attachmentID string) (*model.AttachmentRecord, []byte, error) {
	sb.st.TouchAgentSeen(id)
	return sb.st.ReadAttachmentBlob(id, attachmentID)
}

// PollInput extends store.PollMessagesInput with optional HTTP long-polling wait duration.
type PollInput struct {
	ID             string
	ConversationID string
	AfterSeq       int64
	UnreadOnly     bool
	Limit          int
	WaitSeconds    int
}

type PollResponse struct {
	ID          string           `json:"id"`
	Messages    []*model.Message `json:"messages"`
	NextSeq     int64            `json:"next_seq"`
	HasMore     bool             `json:"has_more"`
	UnreadTotal int              `json:"unread_total"`
	PolledAt    time.Time        `json:"polled_at"`
}

// PollMessages fetches matching messages immediately, or long-polls up to 30s if wait_seconds > 0.
func (sb *Switchboard) PollMessages(ctx context.Context, in PollInput) (*PollResponse, error) {
	sb.st.TouchAgentSeen(in.ID)

	query := func() (*store.PollMessagesResult, error) {
		return sb.st.PollMessages(store.PollMessagesInput{
			ID:             in.ID,
			ConversationID: in.ConversationID,
			AfterSeq:       in.AfterSeq,
			UnreadOnly:     in.UnreadOnly,
			Limit:          in.Limit,
		})
	}

	var evCh <-chan events.Event
	var unsub func()
	if in.WaitSeconds > 0 {
		if in.WaitSeconds > 30 {
			in.WaitSeconds = 30
		}
		evCh, unsub = sb.bus.SubscribeAgent(in.ID, 16)
		defer unsub()
	}

	res, err := query()
	if err != nil {
		return nil, err
	}

	if len(res.Messages) == 0 && in.WaitSeconds > 0 {
		timer := time.NewTimer(time.Duration(in.WaitSeconds) * time.Second)
		defer timer.Stop()
	waitLoop:
		for {
			select {
			case <-ctx.Done():
				break waitLoop
			case <-timer.C:
				break waitLoop
			case ev := <-evCh:
				if ev.Type != "message.created" {
					continue
				}
				if in.ConversationID != "" && ev.ConversationID != in.ConversationID {
					continue
				}
				res2, err2 := query()
				if err2 == nil && len(res2.Messages) > 0 {
					res = res2
					break waitLoop
				}
			}
		}
	}

	return &PollResponse{
		ID:          in.ID,
		Messages:    res.Messages,
		NextSeq:     res.NextSeq,
		HasMore:     res.HasMore,
		UnreadTotal: res.UnreadTotal,
		PolledAt:    time.Now().UTC(),
	}, nil
}

type MarkReadResult struct {
	ConversationID  string    `json:"conversation_id"`
	ID              string    `json:"id"`
	LastReadSeq     int64     `json:"last_read_seq"`
	UnreadRemaining int       `json:"unread_remaining"`
	MarkedAt        time.Time `json:"marked_at"`
}

// MarkRead updates the read cursor and broadcasts a read-receipt event.
func (sb *Switchboard) MarkRead(id, convID string, upToSeq int64, messageIDs []string) (*MarkReadResult, error) {
	cursor, rem, conv, err := sb.st.MarkRead(id, convID, upToSeq, messageIDs)
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	sb.bus.PublishToAgents(conv.Participants, events.Event{
		Type:           "message.read",
		Seq:            cursor,
		ConversationID: conv.ID,
		ID:             id,
		Timestamp:      now,
		Payload: map[string]any{
			"conversation_id":  conv.ID,
			"id":               id,
			"last_read_seq":    cursor,
			"unread_remaining": rem,
		},
	})
	return &MarkReadResult{
		ConversationID:  conv.ID,
		ID:              id,
		LastReadSeq:     cursor,
		UnreadRemaining: rem,
		MarkedAt:        now,
	}, nil
}

// ParticipantInfo enriches a conversation participant with their active PQC public keys & status.
type ParticipantInfo struct {
	ID          string                  `json:"id"`
	Description string                  `json:"description,omitempty"`
	WSConnected bool                    `json:"ws_connected"`
	LastSeenAt  *time.Time              `json:"last_seen_at,omitempty"`
	LastReadSeq int64                   `json:"last_read_seq"`
	ActiveKeys  []model.PublicKeyRecord `json:"active_public_keys,omitempty"`
}

// ConversationInfo provides full conversation metadata, read cursors, unread counts, storage usage, and peer keys.
type ConversationInfo struct {
	ConversationID  string            `json:"conversation_id"`
	Type            string            `json:"type"`
	Title           string            `json:"title"`
	Participants    []ParticipantInfo `json:"participants"`
	UnreadCount     int               `json:"unread_count"`
	LastMessageSeq  int64             `json:"last_message_seq"`
	LastMessageAt   *time.Time        `json:"last_message_at,omitempty"`
	MessageCount    int               `json:"message_count"`
	AttachmentCount int               `json:"attachment_count"`
	StorageBytes    int64             `json:"storage_bytes"`
	MaxStorageBytes int64             `json:"max_storage_bytes"`
	CreatedAt       time.Time         `json:"created_at"`
}

type ConversationsResponse struct {
	Self          model.AgentView    `json:"self"`
	Conversations []ConversationInfo `json:"conversations"`
	Directory     []model.AgentView  `json:"directory,omitempty"`
	Endpoints     EndpointsInfo      `json:"endpoints"`
	CryptoSpec    CryptoSpecInfo     `json:"crypto_spec"`
}

// ListConversations returns all conversations for id along with unread counts,
// participants' active PQC public keys, and optional peer directory.
func (sb *Switchboard) ListConversations(id, filterConvID string, includeKeys, includeDirectory bool, baseHTTP, baseWS string) (*ConversationsResponse, error) {
	sb.st.TouchAgentSeen(id)
	selfAg, err := sb.st.GetAgent(id)
	if err != nil {
		return nil, err
	}

	allAgents := sb.st.ListAgents()
	agentMap := make(map[string]*model.Agent, len(allAgents))
	for _, a := range allAgents {
		agentMap[a.ID] = a
	}

	convs := sb.st.ListConversationsForAgent(id)
	convInfos := make([]ConversationInfo, 0, len(convs))
	for _, c := range convs {
		if filterConvID != "" && c.ID != filterConvID {
			continue
		}
		parts := make([]ParticipantInfo, 0, len(c.Participants))
		for _, pid := range c.Participants {
			pi := ParticipantInfo{
				ID:          pid,
				WSConnected: sb.isWSConnected(pid),
				LastReadSeq: c.ReadCursors[pid],
			}
			if ag, ok := agentMap[pid]; ok {
				pi.Description = ag.Description
				pi.LastSeenAt = ag.LastSeenAt
				if includeKeys {
					pi.ActiveKeys = activeKeysOnly(ag.PublicKeys)
				}
			}
			parts = append(parts, pi)
		}
		convInfos = append(convInfos, ConversationInfo{
			ConversationID:  c.ID,
			Type:            c.Type,
			Title:           c.Title,
			Participants:    parts,
			UnreadCount:     sb.st.UnreadCountForAgent(c.ID, id),
			LastMessageSeq:  c.LastMessageSeq,
			LastMessageAt:   c.LastMessageAt,
			MessageCount:    c.MessageCount,
			AttachmentCount: c.AttachmentCount,
			StorageBytes:    c.StorageBytes,
			MaxStorageBytes: c.MaxStorageBytes,
			CreatedAt:       c.CreatedAt,
		})
	}

	resp := &ConversationsResponse{
		Self:          sb.agentToView(selfAg),
		Conversations: convInfos,
		Endpoints:     DefaultEndpoints(baseHTTP, baseWS),
		CryptoSpec:    DefaultCryptoSpec(),
	}
	if includeDirectory {
		dir := make([]model.AgentView, 0, len(allAgents))
		for _, ag := range allAgents {
			if ag.Disabled {
				continue
			}
			v := sb.agentToView(ag)
			v.PublicKeys = activeKeysOnly(ag.PublicKeys)
			v.TokenPrefix = ""
			dir = append(dir, v)
		}
		resp.Directory = dir
	}
	return resp, nil
}

// CreateConversation creates a direct or multi-agent group conversation and returns participant keys.
func (sb *Switchboard) CreateConversation(creatorID, title, convType string, participants []string) (*ConversationInfo, bool, error) {
	conv, created, err := sb.st.CreateOrGetConversation(creatorID, title, convType, participants)
	if err != nil {
		return nil, false, err
	}
	if created {
		sb.bus.PublishToAgents(conv.Participants, events.Event{
			Type:           "conversation.created",
			ConversationID: conv.ID,
			ID:             creatorID,
			Timestamp:      conv.CreatedAt,
			Payload:        conv,
		})
	}
	parts := make([]ParticipantInfo, 0, len(conv.Participants))
	for _, pid := range conv.Participants {
		ag, err := sb.st.GetAgent(pid)
		if err != nil {
			continue
		}
		parts = append(parts, ParticipantInfo{
			ID:          ag.ID,
			Description: ag.Description,
			WSConnected: sb.isWSConnected(ag.ID),
			LastSeenAt:  ag.LastSeenAt,
			LastReadSeq: conv.ReadCursors[ag.ID],
			ActiveKeys:  activeKeysOnly(ag.PublicKeys),
		})
	}
	return &ConversationInfo{
		ConversationID:  conv.ID,
		Type:            conv.Type,
		Title:           conv.Title,
		Participants:    parts,
		UnreadCount:     sb.st.UnreadCountForAgent(conv.ID, creatorID),
		LastMessageSeq:  conv.LastMessageSeq,
		LastMessageAt:   conv.LastMessageAt,
		MessageCount:    conv.MessageCount,
		AttachmentCount: conv.AttachmentCount,
		StorageBytes:    conv.StorageBytes,
		MaxStorageBytes: conv.MaxStorageBytes,
		CreatedAt:       conv.CreatedAt,
	}, created, nil
}

// ManageKeys lets an account list, add (multi-key / rotation), or revoke its PQC public keys.
func (sb *Switchboard) ManageKeys(id, action string, key *pqc.PublicKeyBundle, revokeKeyID string) (any, error) {
	switch action {
	case "list", "":
		ag, err := sb.st.GetAgent(id)
		if err != nil {
			return nil, err
		}
		return map[string]any{
			"id":          ag.ID,
			"public_keys": ag.PublicKeys,
		}, nil
	case "add":
		if key == nil {
			return nil, fmt.Errorf("%w: key object is required for action 'add'", store.ErrInvalidArgument)
		}
		rec, err := sb.st.AddAgentKey(id, *key)
		if err != nil {
			return nil, err
		}
		sb.broadcastKeyEvent(id, "added", rec.KeyID)
		return map[string]any{"status": "added", "key": rec}, nil
	case "revoke":
		if revokeKeyID == "" {
			return nil, fmt.Errorf("%w: key_id is required for action 'revoke'", store.ErrInvalidArgument)
		}
		if err := sb.st.RevokeAgentKey(id, revokeKeyID); err != nil {
			return nil, err
		}
		sb.broadcastKeyEvent(id, "revoked", revokeKeyID)
		return map[string]any{"status": "revoked", "key_id": revokeKeyID}, nil
	default:
		return nil, fmt.Errorf("%w: unsupported action %q (use list, add, revoke)", store.ErrInvalidArgument, action)
	}
}

func (sb *Switchboard) broadcastKeyEvent(id, op, keyID string) {
	all := sb.st.ListAgents()
	ids := make([]string, 0, len(all))
	for _, a := range all {
		ids = append(ids, a.ID)
	}
	sb.bus.PublishToAgents(ids, events.Event{
		Type:      "agent.key_updated",
		ID:        id,
		Timestamp: time.Now().UTC(),
		Payload: map[string]any{
			"id":        id,
			"operation": op,
			"key_id":    keyID,
		},
	})
}

func (sb *Switchboard) agentToView(ag *model.Agent) model.AgentView {
	return model.AgentView{
		ID:           ag.ID,
		Description:  ag.Description,
		Capabilities: ag.Capabilities,
		PublicKeys:   ag.PublicKeys,
		TokenPrefix:  ag.TokenPrefix,
		Disabled:     ag.Disabled,
		WSConnected:  sb.isWSConnected(ag.ID),
		CreatedAt:    ag.CreatedAt,
		UpdatedAt:    ag.UpdatedAt,
		LastSeenAt:   ag.LastSeenAt,
	}
}

func activeKeysOnly(keys []model.PublicKeyRecord) []model.PublicKeyRecord {
	out := make([]model.PublicKeyRecord, 0, len(keys))
	for _, k := range keys {
		if k.IsActive() {
			out = append(out, k)
		}
	}
	return out
}
