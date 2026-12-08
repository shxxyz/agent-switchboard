package store

import (
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/shxxyz/agent-switchboard/internal/events"
	"github.com/shxxyz/agent-switchboard/internal/model"
	"github.com/shxxyz/agent-switchboard/internal/pqc"
	"github.com/shxxyz/agent-switchboard/internal/protocol"
)

// conversationIndex keeps message bodies out of memory while serving cursor queries.
type conversationIndex struct {
	entries []*messageEntry // ascending sequence
	byID    map[string]*messageEntry
}

type messageEntry struct {
	ID              string
	Seq             int64
	SenderID        string
	CreatedAt       time.Time
	StorageBytes    int64
	AttachmentIDs   []string
	ClientMessageID string
}

type msgLoc struct {
	ConvID  string
	Message string
}

func (s *Store) indexFor(convID string) *conversationIndex {
	index := s.indexes[convID]
	if index == nil {
		index = &conversationIndex{byID: make(map[string]*messageEntry)}
		s.indexes[convID] = index
	}
	return index
}

func (s *Store) indexMessage(convID string, e *messageEntry) {
	index := s.indexFor(convID)
	index.entries = append(index.entries, e)
	index.byID[e.ID] = e
	if e.ClientMessageID != "" {
		s.msgLoc[e.SenderID+"|"+e.ClientMessageID] = msgLoc{ConvID: convID, Message: e.ID}
	}
}

func (s *Store) removeMessagesLocked(convID string, drop map[string]struct{}) []*messageEntry {
	if len(drop) == 0 {
		return nil
	}
	index := s.indexes[convID]
	var removed []*messageEntry
	kept := index.entries[:0]
	for _, e := range index.entries {
		if _, ok := drop[e.ID]; !ok {
			kept = append(kept, e)
			continue
		}
		delete(index.byID, e.ID)
		key := e.SenderID + "|" + e.ClientMessageID
		if s.msgLoc[key].Message == e.ID {
			delete(s.msgLoc, key)
		}
		removed = append(removed, e)
	}
	clear(index.entries[len(kept):])
	index.entries = kept
	return removed
}

func (s *Store) recomputeConversationLocked(convID string) {
	conv, ok := s.state.Conversations[convID]
	if !ok {
		return
	}
	index := s.indexes[convID]
	var storage int64
	var attachments int
	var lastSeq int64
	var lastAt *time.Time
	if index != nil {
		for _, e := range index.entries {
			storage += e.StorageBytes
			attachments += len(e.AttachmentIDs)
			if e.Seq > lastSeq {
				lastSeq = e.Seq
				t := e.CreatedAt
				lastAt = &t
			}
		}
		conv.MessageCount = len(index.entries)
	}
	conv.StorageBytes = storage
	conv.AttachmentCount = attachments
	conv.LastMessageSeq = lastSeq
	conv.LastMessageAt = lastAt
	if conv.MaxStorageBytes <= 0 {
		conv.MaxStorageBytes = s.maxConversationBytes
	}
}

// --- Send ---

type SendMessageInput struct {
	SenderID        string
	ConversationID  string
	To              []string
	Envelope        pqc.Envelope
	AttachmentBlobs map[string][]byte // raw encrypted binary streams keyed by attachment_id
	ReplyToID       string
	ClientMessageID string
	Metadata        map[string]string
}

func (s *Store) SendMessage(in SendMessageInput) (*model.Message, *model.Conversation, error) {
	msg, conv, _, err := s.SaveMessage(in)
	return msg, conv, err
}

// SaveMessage reports whether a message was newly stored or found by its idempotency key.
func (s *Store) SaveMessage(in SendMessageInput) (*model.Message, *model.Conversation, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	sender, ok := s.state.Agents[in.SenderID]
	if !ok || sender.Disabled {
		return nil, nil, false, ErrForbidden
	}

	if in.ClientMessageID != "" {
		if loc, dup := s.msgLoc[in.SenderID+"|"+in.ClientMessageID]; dup {
			if entry, ok := s.indexes[loc.ConvID].byID[loc.Message]; ok {
				m, err := s.readMessage(entry.Seq)
				return m, cloneConversation(s.state.Conversations[loc.ConvID]), false, err
			}
		}
	}

	conv, err := s.resolveConversationLocked(in)
	if err != nil {
		return nil, nil, false, err
	}

	var signerPub *pqc.PublicKeyBundle
	for _, k := range sender.PublicKeys {
		if k.KeyID == in.Envelope.Signature.SignerKeyID && k.IsActive() {
			b := k.ToBundle()
			signerPub = &b
			break
		}
	}
	if signerPub == nil {
		return nil, nil, false, fmt.Errorf("%w: signer_key_id %q is not an active key of %q",
			ErrSignatureInvalid, in.Envelope.Signature.SignerKeyID, in.SenderID)
	}

	if err := pqc.VerifyEnvelopeSignature(&in.Envelope, signerPub, pqc.SigningMetadata{
		ConversationID: conv.ID,
		SenderID:       in.SenderID,
	}); err != nil {
		s.appendAuditLocked("signature_rejected", "", in.SenderID, err.Error())
		return nil, nil, false, fmt.Errorf("%w: %v", ErrSignatureInvalid, err)
	}

	digest := pqc.EnvelopeSigningDigest(&in.Envelope, pqc.SigningMetadata{ConversationID: conv.ID, SenderID: in.SenderID})
	if err := s.rejectReplay(digest); err != nil {
		return nil, nil, false, err
	}

	if err := s.validateRecipientKeys(conv, &in.Envelope); err != nil {
		return nil, nil, false, err
	}

	now := time.Now().UTC()
	msgID := randomID("msg_")

	var totalAttBytes int64
	seenAttachments := make(map[string]bool, len(in.Envelope.Attachments))
	bound := make([]*model.AttachmentRecord, 0, len(in.Envelope.Attachments))
	written := make([]string, 0, len(in.Envelope.Attachments))
	cleanup := func() {
		for _, id := range written {
			_ = os.Remove(s.blobPath(id))
		}
	}

	for _, ref := range in.Envelope.Attachments {
		if !validAttachmentID(ref.AttachmentID) {
			cleanup()
			return nil, nil, false, fmt.Errorf("%w: invalid attachment_id %q", ErrInvalidArgument, ref.AttachmentID)
		}
		if seenAttachments[ref.AttachmentID] {
			cleanup()
			return nil, nil, false, fmt.Errorf("%w: duplicate attachment %q", ErrInvalidArgument, ref.AttachmentID)
		}
		seenAttachments[ref.AttachmentID] = true
		if inline, has := in.AttachmentBlobs[ref.AttachmentID]; has {
			if _, exists := s.state.Attachments[ref.AttachmentID]; exists {
				cleanup()
				return nil, nil, false, fmt.Errorf("%w: attachment %q already exists", ErrAlreadyExists, ref.AttachmentID)
			}
			if int64(len(inline)) > MaxAttachmentBytes {
				cleanup()
				return nil, nil, false, fmt.Errorf("%w: attachment %q exceeds %d bytes", ErrInvalidArgument, ref.AttachmentID, MaxAttachmentBytes)
			}
			gotHash := hexEncode(sha256Sum(inline))
			if ref.CiphertextSHA256 != "" && gotHash != ref.CiphertextSHA256 {
				cleanup()
				return nil, nil, false, fmt.Errorf("%w: attachment %q ciphertext_sha256 mismatch", ErrInvalidArgument, ref.AttachmentID)
			}
			if ref.SizeBytes > 0 && ref.SizeBytes != int64(len(inline)) {
				cleanup()
				return nil, nil, false, fmt.Errorf("%w: attachment %q size_bytes mismatch", ErrInvalidArgument, ref.AttachmentID)
			}
			if err := s.writeBlobFile(ref.AttachmentID, inline); err != nil {
				cleanup()
				return nil, nil, false, fmt.Errorf("persist attachment %q: %w", ref.AttachmentID, err)
			}
			written = append(written, ref.AttachmentID)
			rec := &model.AttachmentRecord{
				ID:               ref.AttachmentID,
				ConversationID:   conv.ID,
				MessageID:        msgID,
				UploaderID:       in.SenderID,
				ContentType:      ref.ContentType,
				Filename:         ref.Filename,
				CiphertextSHA256: gotHash,
				SizeBytes:        int64(len(inline)),
				CreatedAt:        now,
			}
			bound = append(bound, rec)
			totalAttBytes += rec.SizeBytes
			continue
		}

		staged, exists := s.state.Attachments[ref.AttachmentID]
		if !exists {
			cleanup()
			return nil, nil, false, fmt.Errorf("%w: attachment %q not uploaded or attached", ErrNotFound, ref.AttachmentID)
		}
		if staged.UploaderID != in.SenderID {
			cleanup()
			return nil, nil, false, fmt.Errorf("%w: attachment %q belongs to another account", ErrForbidden, ref.AttachmentID)
		}
		if staged.MessageID != "" {
			cleanup()
			return nil, nil, false, fmt.Errorf("%w: attachment %q is already bound to another message", ErrAlreadyExists, ref.AttachmentID)
		}
		if ref.CiphertextSHA256 != "" && staged.CiphertextSHA256 != ref.CiphertextSHA256 {
			cleanup()
			return nil, nil, false, fmt.Errorf("%w: staged attachment %q ciphertext_sha256 mismatch", ErrInvalidArgument, ref.AttachmentID)
		}
		if ref.SizeBytes > 0 && staged.SizeBytes != ref.SizeBytes {
			cleanup()
			return nil, nil, false, fmt.Errorf("%w: staged attachment %q size_bytes mismatch", ErrInvalidArgument, ref.AttachmentID)
		}
		copy := *staged
		staged = &copy
		staged.ConversationID = conv.ID
		staged.MessageID = msgID
		if ref.ContentType != "" {
			staged.ContentType = ref.ContentType
		}
		if ref.Filename != "" {
			staged.Filename = ref.Filename
		}
		bound = append(bound, staged)
		totalAttBytes += staged.SizeBytes
	}

	s.state.NextSeq++
	msg := &model.Message{
		ID:              msgID,
		Seq:             s.state.NextSeq,
		ConversationID:  conv.ID,
		SenderID:        in.SenderID,
		ReplyToID:       in.ReplyToID,
		ClientMessageID: in.ClientMessageID,
		Metadata:        in.Metadata,
		Envelope:        in.Envelope,
		SignatureValid:  true,
		CreatedAt:       now,
	}
	raw, _ := json.Marshal(msg)
	msg.StorageBytes = int64(len(raw)) + totalAttBytes

	if conv.MaxStorageBytes <= 0 {
		conv.MaxStorageBytes = s.maxConversationBytes
	}
	if msg.StorageBytes > conv.MaxStorageBytes {
		cleanup()
		s.state.NextSeq--
		return nil, nil, false, fmt.Errorf("%w: message (%d bytes) exceeds conversation quota (%d bytes)",
			ErrInvalidArgument, msg.StorageBytes, conv.MaxStorageBytes)
	}

	for _, rec := range bound {
		s.state.Attachments[rec.ID] = rec
		s.changed("attachment", rec.ID, rec)
	}

	if s.state.Conversations[conv.ID] == nil {
		s.queueWebhook(events.ConversationCreated(conv))
	}
	s.state.Conversations[conv.ID] = conv
	s.changed("conversation", conv.ID, conv)
	s.changed("setting", "next_seq", msg.Seq)
	s.indexMessage(conv.ID, entryForMessage(msg))

	conv.LastMessageSeq = msg.Seq
	conv.LastMessageAt = &now
	conv.MessageCount++
	conv.AttachmentCount += len(bound)
	conv.StorageBytes += msg.StorageBytes
	if conv.ReadCursors[in.SenderID] < msg.Seq {
		conv.ReadCursors[in.SenderID] = msg.Seq
	}
	sender.LastSeenAt = &now
	s.changed("agent", sender.ID, sender)

	evicted := s.evictToQuotaLocked(conv)
	deletedBlobs := s.dropAttachmentRecords(evicted)

	detail := fmt.Sprintf("Sent message #%d in %s (%d wrapped keys, %d attachment(s), %d bytes, %s verified)",
		msg.Seq, conv.ID, len(msg.Envelope.WrappedKeys), len(bound), msg.StorageBytes, msg.Envelope.Signature.Algorithm)
	if len(evicted) > 0 {
		detail += fmt.Sprintf(" [evicted %d old message(s) to enforce quota]", len(evicted))
	}
	s.queueWebhook(events.MessageCreated(msg))
	s.appendAuditLocked("message_sent", "", in.SenderID, detail)

	if err := s.persistLocked(msg, digest, evicted); err != nil {
		cleanup()
		return nil, nil, false, err
	}
	s.deleteBlobs(deletedBlobs)
	return cloneMessage(msg), cloneConversation(conv), true, nil
}

// validateRecipientKeys runs under the store lock, so key rotation cannot race this check.
func (s *Store) validateRecipientKeys(conv *model.Conversation, env *pqc.Envelope) error {
	type recipient struct{ id, keyID string }
	expected := make(map[recipient]string)
	for _, id := range conv.Participants {
		agent := s.state.Agents[id]
		if agent == nil || agent.Disabled {
			return fmt.Errorf("%w: participant %q is unavailable", ErrRecipientKeys, id)
		}
		count := 0
		for _, key := range agent.PublicKeys {
			if key.IsActive() {
				expected[recipient{id, key.KeyID}] = key.EncryptionAlgorithm
				count++
			}
		}
		if count == 0 {
			return fmt.Errorf("%w: participant %q has no active encryption keys", ErrRecipientKeys, id)
		}
	}
	for _, wrapped := range env.WrappedKeys {
		pair := recipient{wrapped.RecipientID, wrapped.RecipientKeyID}
		algorithm, ok := expected[pair]
		if !ok || algorithm != wrapped.Algorithm {
			return fmt.Errorf("%w: unexpected, duplicate, stale or incompatible key %q for %q", ErrRecipientKeys, pair.keyID, pair.id)
		}
		delete(expected, pair)
	}
	if len(expected) != 0 {
		return fmt.Errorf("%w: envelope omits %d active key(s); refresh participant keys and seal again", ErrRecipientKeys, len(expected))
	}
	return nil
}

func (s *Store) resolveConversationLocked(in SendMessageInput) (*model.Conversation, error) {
	if in.ConversationID != "" {
		conv, ok := s.state.Conversations[in.ConversationID]
		if !ok {
			return nil, fmt.Errorf("%w: conversation %q not found", ErrNotFound, in.ConversationID)
		}
		if !containsString(conv.Participants, in.SenderID) {
			return nil, fmt.Errorf("%w: %q is not a participant of %q", ErrForbidden, in.SenderID, conv.ID)
		}
		return conv, nil
	}
	if len(in.To) == 0 {
		return nil, fmt.Errorf("%w: either conversation_id or to is required", ErrInvalidArgument)
	}
	set := map[string]struct{}{in.SenderID: {}}
	for _, to := range in.To {
		to = strings.TrimSpace(to)
		if to == "" {
			continue
		}
		if _, ok := s.state.Agents[to]; !ok {
			return nil, fmt.Errorf("%w: recipient id %q not found", ErrNotFound, to)
		}
		set[to] = struct{}{}
	}
	if len(set) < 2 {
		return nil, fmt.Errorf("%w: at least one other recipient id is required", ErrInvalidArgument)
	}
	participants := make([]string, 0, len(set))
	for id := range set {
		participants = append(participants, id)
	}
	sort.Strings(participants)

	convType := "direct"
	if len(participants) > 2 {
		convType = "group"
	}
	convID := protocol.ConversationIDFor(participants)
	if existing, ok := s.state.Conversations[convID]; ok {
		return existing, nil
	}
	conv := &model.Conversation{
		ID:              convID,
		Type:            convType,
		Title:           strings.Join(participants, " ↔ "),
		Participants:    participants,
		ReadCursors:     make(map[string]int64, len(participants)),
		MaxStorageBytes: s.maxConversationBytes,
		CreatedAt:       time.Now().UTC(),
		CreatedBy:       in.SenderID,
	}
	return conv, nil
}

func (s *Store) evictToQuotaLocked(conv *model.Conversation) []*messageEntry {
	if conv.StorageBytes <= conv.MaxStorageBytes {
		return nil
	}
	drop := make(map[string]struct{})
	projected := conv.StorageBytes
	for _, e := range s.indexes[conv.ID].entries {
		if projected <= conv.MaxStorageBytes {
			break
		}
		drop[e.ID] = struct{}{}
		projected -= e.StorageBytes
	}
	removed := s.removeMessagesLocked(conv.ID, drop)
	s.recomputeConversationLocked(conv.ID)
	conv.EvictedMessages += len(removed)
	return removed
}

func (s *Store) dropAttachmentRecords(entries []*messageEntry) []string {
	var deleted []string
	for _, e := range entries {
		for _, id := range e.AttachmentIDs {
			if rec := s.state.Attachments[id]; rec != nil && rec.MessageID == e.ID {
				delete(s.state.Attachments, id)
				s.changed("attachment", id, nil)
				deleted = append(deleted, id)
			}
		}
	}
	return deleted
}

func (s *Store) deleteBlobs(ids []string) {
	for _, id := range ids {
		if validAttachmentID(id) {
			_ = os.Remove(s.blobPath(id))
		}
	}
}

// --- Read paths ---

type PollMessagesInput struct {
	ID             string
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

func (s *Store) PollMessages(in PollMessagesInput) (*PollMessagesResult, error) {
	if in.Limit <= 0 {
		in.Limit = 50
	}
	if in.Limit > 200 {
		in.Limit = 200
	}

	s.mu.RLock()
	defer s.mu.RUnlock()

	if _, ok := s.state.Agents[in.ID]; !ok {
		return nil, ErrNotFound
	}

	unreadTotal := 0
	var candidates []*messageEntry

	for convID, conv := range s.state.Conversations {
		if !containsString(conv.Participants, in.ID) {
			continue
		}
		if in.ConversationID != "" && convID != in.ConversationID {
			continue
		}
		unreadTotal += s.unreadCountLocked(convID, in.ID)

		index := s.indexes[convID]
		if index == nil {
			continue
		}
		start := sort.Search(len(index.entries), func(i int) bool { return index.entries[i].Seq > in.AfterSeq })
		for _, e := range index.entries[start:] {
			if in.UnreadOnly {
				if e.SenderID == in.ID || e.Seq <= conv.ReadCursors[in.ID] {
					continue
				}
			}
			candidates = append(candidates, e)
		}
	}
	if in.ConversationID != "" {
		if conv, ok := s.state.Conversations[in.ConversationID]; !ok || !containsString(conv.Participants, in.ID) {
			return nil, ErrForbidden
		}
	}

	sort.Slice(candidates, func(i, j int) bool { return candidates[i].Seq < candidates[j].Seq })

	res := &PollMessagesResult{NextSeq: in.AfterSeq, UnreadTotal: unreadTotal}
	for _, c := range candidates {
		if len(res.Messages) >= in.Limit {
			res.HasMore = true
			break
		}
		m, err := s.readMessage(c.Seq)
		if err != nil {
			return nil, err
		}
		res.Messages = append(res.Messages, m)
		if m.Seq > res.NextSeq {
			res.NextSeq = m.Seq
		}
	}
	return res, nil
}

type GetHistoryInput struct {
	ID             string
	ConversationID string
	Limit          int
	Page           int
	BeforeSeq      int64
}

type GetHistoryResult struct {
	ConversationID  string           `json:"conversation_id"`
	Messages        []*model.Message `json:"messages"`
	Page            int              `json:"page,omitempty"`
	Limit           int              `json:"limit"`
	TotalMessages   int              `json:"total_messages"`
	TotalPages      int              `json:"total_pages"`
	HasMore         bool             `json:"has_more"`
	NextBeforeSeq   int64            `json:"next_before_seq,omitempty"`
	StorageBytes    int64            `json:"storage_bytes"`
	MaxStorageBytes int64            `json:"max_storage_bytes"`
}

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
	if !containsString(conv.Participants, in.ID) {
		return nil, ErrForbidden
	}

	index := s.indexes[conv.ID]
	var entries []*messageEntry
	if index != nil {
		entries = index.entries
	}
	total := len(entries)
	totalPages := 0
	if total > 0 {
		totalPages = (total + limit - 1) / limit
	}

	var slice []*messageEntry
	var hasMore bool
	pageUsed := 0

	if in.BeforeSeq > 0 {
		end := sort.Search(len(entries), func(i int) bool { return entries[i].Seq >= in.BeforeSeq })
		start := end - limit
		if start < 0 {
			start = 0
		}
		slice = entries[start:end]
		hasMore = start > 0
	} else {
		page := in.Page
		if page < 1 {
			page = 1
		}
		pageUsed = page
		end := 0
		if page <= totalPages {
			end = total - (page-1)*limit
		}
		start := end - limit
		if start < 0 {
			start = 0
		}
		slice = entries[start:end]
		hasMore = start > 0
	}

	out := make([]*model.Message, 0, len(slice))
	for _, e := range slice {
		m, err := s.readMessage(e.Seq)
		if err != nil {
			return nil, err
		}
		out = append(out, m)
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

// ListConversationMessages returns the newest `limit` messages of a conversation.
func (s *Store) ListConversationMessages(convID string, limit int) ([]*model.Message, error) {
	msgs, _, _, err := s.ListConversationMessagesPage(convID, 0, limit)
	return msgs, err
}

// ListConversationMessagesPage supports backwards pagination for the WebUI ledger.
func (s *Store) ListConversationMessagesPage(convID string, beforeSeq int64, limit int) ([]*model.Message, bool, int64, error) {
	if limit <= 0 {
		limit = 50
	}
	if limit > 200 {
		limit = 200
	}
	s.mu.RLock()
	defer s.mu.RUnlock()

	if _, ok := s.state.Conversations[convID]; !ok {
		return nil, false, 0, ErrNotFound
	}
	index := s.indexes[convID]
	if index == nil || len(index.entries) == 0 {
		return []*model.Message{}, false, 0, nil
	}
	end := len(index.entries)
	if beforeSeq > 0 {
		end = sort.Search(len(index.entries), func(i int) bool { return index.entries[i].Seq >= beforeSeq })
	}
	start := end - limit
	if start < 0 {
		start = 0
	}
	out := make([]*model.Message, 0, end-start)
	for _, e := range index.entries[start:end] {
		m, err := s.readMessage(e.Seq)
		if err != nil {
			return nil, false, 0, err
		}
		out = append(out, m)
	}
	hasMore := start > 0
	var nextBefore int64
	if hasMore && len(out) > 0 {
		nextBefore = out[0].Seq
	}
	return out, hasMore, nextBefore, nil
}

// MarkRead advances the read cursor and returns the new state.
func (s *Store) MarkRead(id, convID string, upToSeq int64, messageIDs []string) (int64, int, *model.Conversation, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	conv, ok := s.state.Conversations[convID]
	if !ok {
		return 0, 0, nil, ErrNotFound
	}
	if !containsString(conv.Participants, id) {
		return 0, 0, nil, ErrForbidden
	}

	target := upToSeq
	if len(messageIDs) > 0 {
		want := make(map[string]struct{}, len(messageIDs))
		for _, mid := range messageIDs {
			want[mid] = struct{}{}
		}
		if index := s.indexes[convID]; index != nil {
			for _, e := range index.entries {
				if _, hit := want[e.ID]; hit && e.Seq > target {
					target = e.Seq
				}
			}
		}
	}
	if (target == 0 && len(messageIDs) == 0) || target > conv.LastMessageSeq {
		target = conv.LastMessageSeq
	}
	if target > conv.ReadCursors[id] {
		conv.ReadCursors[id] = target
	}
	now := time.Now().UTC()
	if ag, ok := s.state.Agents[id]; ok {
		ag.LastSeenAt = &now
		s.changed("agent", id, ag)
	}
	s.changed("conversation", convID, conv)
	remaining := s.unreadCountLocked(convID, id)
	s.queueWebhook(events.MessageRead(convID, id, conv.ReadCursors[id], remaining, now))
	if err := s.saveLocked(); err != nil {
		return 0, 0, nil, err
	}
	return conv.ReadCursors[id], remaining, cloneConversation(conv), nil
}

type PruneConversationInput struct {
	ClearAll  bool  `json:"clear_all"`
	KeepLast  *int  `json:"keep_last,omitempty"`
	BeforeSeq int64 `json:"before_seq,omitempty"`
	MaxBytes  int64 `json:"max_bytes,omitempty"`
}

type PruneConversationResult struct {
	ConversationID     string `json:"conversation_id"`
	DeletedMessages    int    `json:"deleted_messages"`
	DeletedAttachments int    `json:"deleted_attachments"`
	FreedBytes         int64  `json:"freed_bytes"`
	RemainingMessages  int    `json:"remaining_messages"`
	RemainingBytes     int64  `json:"remaining_bytes"`
}

// PruneConversation deletes old messages (and their encrypted blobs) on demand.
func (s *Store) PruneConversation(convID string, in PruneConversationInput) (*PruneConversationResult, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	conv, ok := s.state.Conversations[convID]
	if !ok {
		return nil, ErrNotFound
	}
	index := s.indexes[convID]
	if index == nil {
		return &PruneConversationResult{ConversationID: convID}, nil
	}

	drop := make(map[string]struct{})
	switch {
	case in.ClearAll:
		for _, e := range index.entries {
			drop[e.ID] = struct{}{}
		}
	case in.KeepLast != nil:
		keep := *in.KeepLast
		if keep < 0 {
			keep = 0
		}
		if len(index.entries) > keep {
			for _, e := range index.entries[:len(index.entries)-keep] {
				drop[e.ID] = struct{}{}
			}
		}
	case in.BeforeSeq > 0:
		for _, e := range index.entries {
			if e.Seq < in.BeforeSeq {
				drop[e.ID] = struct{}{}
			}
		}
	case in.MaxBytes > 0:
		cur := conv.StorageBytes
		for _, e := range index.entries {
			if cur <= in.MaxBytes {
				break
			}
			drop[e.ID] = struct{}{}
			cur -= e.StorageBytes
		}
	default:
		return nil, fmt.Errorf("%w: specify clear_all, keep_last, before_seq, or max_bytes", ErrInvalidArgument)
	}

	var freed int64
	for _, e := range index.entries {
		if _, rm := drop[e.ID]; rm {
			freed += e.StorageBytes
		}
	}
	dropped := s.removeMessagesLocked(convID, drop)
	deletedBlobs := s.dropAttachmentRecords(dropped)
	s.recomputeConversationLocked(convID)

	if len(dropped) > 0 {
		s.changed("conversation", convID, conv)
		s.appendAuditLocked("conversation_pruned", "", "admin",
			fmt.Sprintf("Pruned %d message(s) / %d attachment(s) (%d bytes) from %s", len(dropped), len(deletedBlobs), freed, convID))
		if err := s.persistLocked(nil, nil, dropped); err != nil {
			return nil, err
		}
		s.deleteBlobs(deletedBlobs)
	}

	return &PruneConversationResult{
		ConversationID:     convID,
		DeletedMessages:    len(dropped),
		DeletedAttachments: len(deletedBlobs),
		FreedBytes:         freed,
		RemainingMessages:  conv.MessageCount,
		RemainingBytes:     conv.StorageBytes,
	}, nil
}

// Stats returns summary counters for the WebUI overview.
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
	var totalMsgs int
	for _, c := range s.state.Conversations {
		totalBytes += c.StorageBytes
		totalMsgs += c.MessageCount
	}
	return Stats{
		AgentsTotal:        len(s.state.Agents),
		ActiveTokens:       activeTokens,
		ConversationsTotal: len(s.state.Conversations),
		MessagesTotal:      totalMsgs,
		AttachmentsTotal:   len(s.state.Attachments),
		TotalStorageBytes:  totalBytes,
		ActiveIPBans:       activeBans,
		CurrentSeq:         s.state.NextSeq,
	}
}
