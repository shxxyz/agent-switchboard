package store

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/shxxyz/agent-switchboard/internal/model"
	"github.com/shxxyz/agent-switchboard/internal/pqc"
)

// convLog is the in-memory index over one append-only conversation log file.
// Only fixed-size metadata is held in RAM; message bodies are read from disk on demand.
type convLog struct {
	path    string
	entries []*messageEntry // chronological (ascending seq)
	byID    map[string]*messageEntry
}

// messageEntry locates one JSON line inside a conversation log.
type messageEntry struct {
	ID              string
	Seq             int64
	SenderID        string
	CreatedAt       time.Time
	Offset          int64
	Length          int
	StorageBytes    int64
	AttachmentIDs   []string
	ClientMessageID string
}

type msgLoc struct {
	ConvID  string
	Message string
}

func (s *Store) logPath(convID string) string {
	return filepath.Join(s.logDir, convID+".jsonl")
}

func (s *Store) logFor(convID string) *convLog {
	if l, ok := s.logs[convID]; ok {
		return l
	}
	l := &convLog{path: s.logPath(convID), byID: make(map[string]*messageEntry)}
	s.logs[convID] = l
	return l
}

// loadLogsLocked rebuilds every conversation index by scanning its log file once at startup.
func (s *Store) loadLogsLocked() error {
	for convID := range s.state.Conversations {
		path := s.logPath(convID)
		f, err := os.Open(path)
		if err != nil {
			if os.IsNotExist(err) {
				continue
			}
			return err
		}
		log := s.logFor(convID)
		if err := log.scan(f); err != nil {
			_ = f.Close()
			return fmt.Errorf("%s: %w", path, err)
		}
		_ = f.Close()
		s.recomputeConversationLocked(convID)
	}
	return nil
}

func (l *convLog) scan(r io.Reader) error {
	br := bufio.NewReaderSize(r, 1<<20)
	var offset int64
	for {
		line, err := br.ReadBytes('\n')
		if len(line) > 0 && line[len(line)-1] == '\n' {
			raw := line[:len(line)-1]
			var m model.Message
			if json.Unmarshal(raw, &m) == nil && m.ID != "" {
				entry := &messageEntry{
					ID:              m.ID,
					Seq:             m.Seq,
					SenderID:        m.SenderID,
					CreatedAt:       m.CreatedAt,
					Offset:          offset,
					Length:          len(raw),
					StorageBytes:    m.StorageBytes,
					ClientMessageID: m.ClientMessageID,
				}
				if entry.StorageBytes <= 0 {
					entry.StorageBytes = int64(len(raw))
				}
				for _, att := range m.Envelope.Attachments {
					entry.AttachmentIDs = append(entry.AttachmentIDs, att.AttachmentID)
				}
				l.entries = append(l.entries, entry)
				l.byID[entry.ID] = entry
			}
			offset += int64(len(line))
		}
		if err != nil {
			if err == io.EOF {
				break
			}
			return err
		}
	}
	sort.Slice(l.entries, func(i, j int) bool { return l.entries[i].Seq < l.entries[j].Seq })
	return nil
}

// migrateLegacyMessagesLocked converts a schema<=2 state.json (inline messages) into log files.
func (s *Store) migrateLegacyMessagesLocked() error {
	byConv := make(map[string][]*model.Message)
	for _, m := range s.state.LegacyMessages {
		if m != nil {
			byConv[m.ConversationID] = append(byConv[m.ConversationID], m)
		}
	}
	for convID, msgs := range byConv {
		sort.Slice(msgs, func(i, j int) bool { return msgs[i].Seq < msgs[j].Seq })
		log := s.logFor(convID)
		var offset int64
		f, err := os.OpenFile(log.path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
		if err != nil {
			return err
		}
		w := bufio.NewWriterSize(f, 1<<20)
		for _, m := range msgs {
			if m.StorageBytes <= 0 {
				if raw, err := json.Marshal(m); err == nil {
					m.StorageBytes = int64(len(raw))
				}
			}
			raw, err := json.Marshal(m)
			if err != nil {
				_ = f.Close()
				return err
			}
			if _, err := w.Write(raw); err != nil {
				_ = f.Close()
				return err
			}
			if err := w.WriteByte('\n'); err != nil {
				_ = f.Close()
				return err
			}
			entry := &messageEntry{
				ID:              m.ID,
				Seq:             m.Seq,
				SenderID:        m.SenderID,
				CreatedAt:       m.CreatedAt,
				Offset:          offset,
				Length:          len(raw),
				StorageBytes:    m.StorageBytes,
				ClientMessageID: m.ClientMessageID,
			}
			for _, att := range m.Envelope.Attachments {
				entry.AttachmentIDs = append(entry.AttachmentIDs, att.AttachmentID)
			}
			log.entries = append(log.entries, entry)
			log.byID[entry.ID] = entry
			offset += int64(len(raw)) + 1
		}
		if err := w.Flush(); err != nil {
			_ = f.Close()
			return err
		}
		if err := f.Sync(); err != nil {
			_ = f.Close()
			return err
		}
		_ = f.Close()
	}
	s.state.LegacyMessages = nil
	return nil
}

// appendMessageLocked durably appends one marshalled message to its conversation log.
func (s *Store) appendMessageLocked(convID string, msg *model.Message) (*messageEntry, error) {
	log := s.logFor(convID)
	raw, err := json.Marshal(msg)
	if err != nil {
		return nil, err
	}
	f, err := os.OpenFile(log.path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return nil, err
	}
	offset, err := f.Seek(0, io.SeekEnd)
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	if _, err := f.Write(append(raw, '\n')); err != nil {
		_ = f.Close()
		return nil, err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return nil, err
	}
	if err := f.Close(); err != nil {
		return nil, err
	}

	entry := &messageEntry{
		ID:              msg.ID,
		Seq:             msg.Seq,
		SenderID:        msg.SenderID,
		CreatedAt:       msg.CreatedAt,
		Offset:          offset,
		Length:          len(raw),
		StorageBytes:    msg.StorageBytes,
		ClientMessageID: msg.ClientMessageID,
	}
	for _, att := range msg.Envelope.Attachments {
		entry.AttachmentIDs = append(entry.AttachmentIDs, att.AttachmentID)
	}
	log.entries = append(log.entries, entry)
	log.byID[entry.ID] = entry
	if entry.ClientMessageID != "" {
		s.msgLoc[entry.SenderID+"|"+entry.ClientMessageID] = msgLoc{ConvID: convID, Message: entry.ID}
	}
	return entry, nil
}

// readEntryLocked loads a single message body using its recorded offset.
func (s *Store) readEntryLocked(convID string, e *messageEntry) (*model.Message, error) {
	f, err := os.Open(s.logPath(convID))
	if err != nil {
		return nil, err
	}
	defer f.Close()
	buf := make([]byte, e.Length)
	if _, err := f.ReadAt(buf, e.Offset); err != nil {
		return nil, err
	}
	var m model.Message
	if err := json.Unmarshal(buf, &m); err != nil {
		return nil, err
	}
	return &m, nil
}

// compactLogLocked rewrites a conversation log without the dropped messages and re-offsets survivors.
func (s *Store) compactLogLocked(convID string, log *convLog, drop map[string]struct{}) ([]*messageEntry, error) {
	if len(drop) == 0 {
		return nil, nil
	}
	src, err := os.Open(log.path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	defer src.Close()

	tmp := log.path + ".tmp"
	dst, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return nil, err
	}
	w := bufio.NewWriterSize(dst, 1<<20)

	var dropped []*messageEntry
	kept := make([]*messageEntry, 0, len(log.entries))
	var offset int64
	for _, e := range log.entries {
		if _, rm := drop[e.ID]; rm {
			dropped = append(dropped, e)
			continue
		}
		buf := make([]byte, e.Length)
		if _, err := src.ReadAt(buf, e.Offset); err != nil {
			_ = dst.Close()
			_ = os.Remove(tmp)
			return nil, err
		}
		if _, err := w.Write(buf); err != nil {
			_ = dst.Close()
			_ = os.Remove(tmp)
			return nil, err
		}
		if err := w.WriteByte('\n'); err != nil {
			_ = dst.Close()
			_ = os.Remove(tmp)
			return nil, err
		}
		e.Offset = offset
		offset += int64(e.Length) + 1
		kept = append(kept, e)
	}
	if err := w.Flush(); err != nil {
		_ = dst.Close()
		_ = os.Remove(tmp)
		return nil, err
	}
	if err := dst.Sync(); err != nil {
		_ = dst.Close()
		_ = os.Remove(tmp)
		return nil, err
	}
	if err := dst.Close(); err != nil {
		_ = os.Remove(tmp)
		return nil, err
	}
	if err := os.Rename(tmp, log.path); err != nil {
		return nil, err
	}

	log.entries = kept
	log.byID = make(map[string]*messageEntry, len(kept))
	for _, e := range kept {
		log.byID[e.ID] = e
	}
	for _, e := range dropped {
		if e.ClientMessageID != "" {
			delete(s.msgLoc, e.SenderID+"|"+e.ClientMessageID)
		}
	}
	return dropped, nil
}

func (s *Store) recomputeConversationLocked(convID string) {
	conv, ok := s.state.Conversations[convID]
	if !ok {
		return
	}
	log := s.logs[convID]
	var storage int64
	var attachments int
	var lastSeq int64
	var lastAt *time.Time
	if log != nil {
		for _, e := range log.entries {
			storage += e.StorageBytes
			attachments += len(e.AttachmentIDs)
			if e.Seq > lastSeq {
				lastSeq = e.Seq
				t := e.CreatedAt
				lastAt = &t
			}
		}
		conv.MessageCount = len(log.entries)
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
	s.mu.Lock()
	defer s.mu.Unlock()

	sender, ok := s.state.Agents[in.SenderID]
	if !ok || sender.Disabled {
		return nil, nil, ErrForbidden
	}

	if in.ClientMessageID != "" {
		if loc, dup := s.msgLoc[in.SenderID+"|"+in.ClientMessageID]; dup {
			if entry, ok := s.logs[loc.ConvID].byID[loc.Message]; ok {
				if m, err := s.readEntryLocked(loc.ConvID, entry); err == nil {
					return m, cloneConversation(s.state.Conversations[loc.ConvID]), nil
				}
			}
		}
	}

	conv, err := s.resolveConversationLocked(in)
	if err != nil {
		return nil, nil, err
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
		return nil, nil, fmt.Errorf("%w: signer_key_id %q is not an active key of %q",
			ErrSignatureInvalid, in.Envelope.Signature.SignerKeyID, in.SenderID)
	}

	if err := pqc.VerifyEnvelopeSignature(&in.Envelope, signerPub, pqc.SigningMetadata{
		ConversationID: conv.ID,
		SenderID:       in.SenderID,
	}); err != nil {
		s.appendAuditLocked("signature_rejected", "", in.SenderID, err.Error())
		return nil, nil, fmt.Errorf("%w: %v", ErrSignatureInvalid, err)
	}

	// Validate wrapped keys. Missing agents are a hard error rather than a nil dereference.
	if len(in.Envelope.WrappedKeys) == 0 {
		return nil, nil, fmt.Errorf("%w: envelope.wrapped_keys cannot be empty", ErrInvalidArgument)
	}
	for _, wk := range in.Envelope.WrappedKeys {
		if !containsString(conv.Participants, wk.RecipientID) {
			return nil, nil, fmt.Errorf("%w: wrapped_key recipient %q is not a participant in %q",
				ErrInvalidArgument, wk.RecipientID, conv.ID)
		}
		target, ok := s.state.Agents[wk.RecipientID]
		if !ok || target == nil {
			return nil, nil, fmt.Errorf("%w: recipient %q is no longer registered",
				ErrInvalidArgument, wk.RecipientID)
		}
		found := false
		for _, k := range target.PublicKeys {
			if k.KeyID == wk.RecipientKeyID && k.IsActive() {
				found = true
				break
			}
		}
		if !found {
			return nil, nil, fmt.Errorf("%w: wrapped_key %q is not an active key of %q",
				ErrInvalidArgument, wk.RecipientKeyID, wk.RecipientID)
		}
	}

	now := time.Now().UTC()
	msgID := randomID("msg_")

	var totalAttBytes int64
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
			return nil, nil, fmt.Errorf("%w: invalid attachment_id %q", ErrInvalidArgument, ref.AttachmentID)
		}
		if inline, has := in.AttachmentBlobs[ref.AttachmentID]; has {
			if int64(len(inline)) > MaxAttachmentBytes {
				cleanup()
				return nil, nil, fmt.Errorf("%w: attachment %q exceeds %d bytes", ErrInvalidArgument, ref.AttachmentID, MaxAttachmentBytes)
			}
			gotHash := hexEncode(sha256Sum(inline))
			if ref.CiphertextSHA256 != "" && gotHash != ref.CiphertextSHA256 {
				cleanup()
				return nil, nil, fmt.Errorf("%w: attachment %q ciphertext_sha256 mismatch", ErrInvalidArgument, ref.AttachmentID)
			}
			if ref.SizeBytes > 0 && ref.SizeBytes != int64(len(inline)) {
				cleanup()
				return nil, nil, fmt.Errorf("%w: attachment %q size_bytes mismatch", ErrInvalidArgument, ref.AttachmentID)
			}
			if err := s.writeBlobFile(ref.AttachmentID, inline); err != nil {
				cleanup()
				return nil, nil, fmt.Errorf("persist attachment %q: %w", ref.AttachmentID, err)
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
			return nil, nil, fmt.Errorf("%w: attachment %q not uploaded or attached", ErrNotFound, ref.AttachmentID)
		}
		if staged.UploaderID != in.SenderID {
			cleanup()
			return nil, nil, fmt.Errorf("%w: attachment %q belongs to another account", ErrForbidden, ref.AttachmentID)
		}
		if staged.MessageID != "" {
			cleanup()
			return nil, nil, fmt.Errorf("%w: attachment %q is already bound to another message", ErrAlreadyExists, ref.AttachmentID)
		}
		if ref.CiphertextSHA256 != "" && staged.CiphertextSHA256 != ref.CiphertextSHA256 {
			cleanup()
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
		return nil, nil, fmt.Errorf("%w: message (%d bytes) exceeds conversation quota (%d bytes)",
			ErrInvalidArgument, msg.StorageBytes, conv.MaxStorageBytes)
	}

	for _, rec := range bound {
		s.state.Attachments[rec.ID] = rec
	}

	if _, err := s.appendMessageLocked(conv.ID, msg); err != nil {
		cleanup()
		s.state.NextSeq--
		return nil, nil, err
	}

	conv.LastMessageSeq = msg.Seq
	conv.LastMessageAt = &now
	conv.MessageCount++
	conv.AttachmentCount += len(bound)
	conv.StorageBytes += msg.StorageBytes
	if conv.ReadCursors[in.SenderID] < msg.Seq {
		conv.ReadCursors[in.SenderID] = msg.Seq
	}
	sender.LastSeenAt = &now

	evicted := s.evictToQuotaLocked(conv, msg.ID)

	detail := fmt.Sprintf("Sent message #%d in %s (%d wrapped keys, %d attachment(s), %d bytes, %s verified)",
		msg.Seq, conv.ID, len(msg.Envelope.WrappedKeys), len(bound), msg.StorageBytes, msg.Envelope.Signature.Algorithm)
	if evicted > 0 {
		detail += fmt.Sprintf(" [evicted %d old message(s) to enforce quota]", evicted)
	}
	s.appendAuditLocked("message_sent", "", in.SenderID, detail)

	if err := s.saveLocked(); err != nil {
		return nil, nil, err
	}
	return cloneMessage(msg), cloneConversation(conv), nil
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
	convID := ConversationIDFor(participants)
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
	s.state.Conversations[conv.ID] = conv
	s.logFor(conv.ID)
	return conv, nil
}

func (s *Store) evictToQuotaLocked(conv *model.Conversation, protect string) int {
	if conv.MaxStorageBytes <= 0 {
		conv.MaxStorageBytes = s.maxConversationBytes
	}
	if conv.StorageBytes <= conv.MaxStorageBytes {
		return 0
	}
	log := s.logFor(conv.ID)
	drop := make(map[string]struct{})
	projected := conv.StorageBytes
	for _, e := range log.entries {
		if projected <= conv.MaxStorageBytes {
			break
		}
		if e.ID == protect {
			continue
		}
		drop[e.ID] = struct{}{}
		projected -= e.StorageBytes
	}
	if len(drop) == 0 {
		return 0
	}
	dropped, err := s.compactLogLocked(conv.ID, log, drop)
	if err != nil {
		return 0
	}
	s.dropAttachmentsLocked(dropped)
	s.recomputeConversationLocked(conv.ID)
	conv.EvictedMessages += len(dropped)
	return len(dropped)
}

func (s *Store) dropAttachmentsLocked(entries []*messageEntry) int {
	n := 0
	for _, e := range entries {
		for _, attID := range e.AttachmentIDs {
			if _, ok := s.state.Attachments[attID]; ok {
				_ = os.Remove(s.blobPath(attID))
				delete(s.state.Attachments, attID)
				n++
			}
		}
	}
	return n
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
	type candidate struct {
		convID string
		entry  *messageEntry
	}
	var candidates []candidate

	for convID, conv := range s.state.Conversations {
		if !containsString(conv.Participants, in.ID) {
			continue
		}
		if in.ConversationID != "" && convID != in.ConversationID {
			continue
		}
		unreadTotal += s.unreadCountLocked(convID, in.ID)

		log := s.logs[convID]
		if log == nil {
			continue
		}
		start := sort.Search(len(log.entries), func(i int) bool { return log.entries[i].Seq > in.AfterSeq })
		for _, e := range log.entries[start:] {
			if in.UnreadOnly {
				if e.SenderID == in.ID || e.Seq <= conv.ReadCursors[in.ID] {
					continue
				}
			}
			candidates = append(candidates, candidate{convID: convID, entry: e})
		}
	}
	if in.ConversationID != "" {
		if conv, ok := s.state.Conversations[in.ConversationID]; !ok || !containsString(conv.Participants, in.ID) {
			return nil, ErrForbidden
		}
	}

	sort.Slice(candidates, func(i, j int) bool { return candidates[i].entry.Seq < candidates[j].entry.Seq })

	res := &PollMessagesResult{NextSeq: in.AfterSeq, UnreadTotal: unreadTotal}
	for _, c := range candidates {
		if len(res.Messages) >= in.Limit {
			res.HasMore = true
			break
		}
		m, err := s.readEntryLocked(c.convID, c.entry)
		if err != nil {
			continue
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

	log := s.logs[conv.ID]
	var entries []*messageEntry
	if log != nil {
		entries = log.entries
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
		end := total - (page-1)*limit
		if end < 0 {
			end = 0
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
		if m, err := s.readEntryLocked(conv.ID, e); err == nil {
			out = append(out, m)
		}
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
	log := s.logs[convID]
	if log == nil || len(log.entries) == 0 {
		return []*model.Message{}, false, 0, nil
	}
	end := len(log.entries)
	if beforeSeq > 0 {
		end = sort.Search(len(log.entries), func(i int) bool { return log.entries[i].Seq >= beforeSeq })
	}
	start := end - limit
	if start < 0 {
		start = 0
	}
	out := make([]*model.Message, 0, end-start)
	for _, e := range log.entries[start:end] {
		if m, err := s.readEntryLocked(convID, e); err == nil {
			out = append(out, m)
		}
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
		if log := s.logs[convID]; log != nil {
			for _, e := range log.entries {
				if _, hit := want[e.ID]; hit && e.Seq > target {
					target = e.Seq
				}
			}
		}
	}
	if target == 0 || target > conv.LastMessageSeq {
		target = conv.LastMessageSeq
	}
	if target > conv.ReadCursors[id] {
		conv.ReadCursors[id] = target
	}
	now := time.Now().UTC()
	if ag, ok := s.state.Agents[id]; ok {
		ag.LastSeenAt = &now
	}
	if err := s.saveLocked(); err != nil {
		return 0, 0, nil, err
	}
	return conv.ReadCursors[id], s.unreadCountLocked(convID, id), cloneConversation(conv), nil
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
	log := s.logs[convID]
	if log == nil {
		return &PruneConversationResult{ConversationID: convID}, nil
	}

	drop := make(map[string]struct{})
	switch {
	case in.ClearAll:
		for _, e := range log.entries {
			drop[e.ID] = struct{}{}
		}
	case in.KeepLast != nil:
		keep := *in.KeepLast
		if keep < 0 {
			keep = 0
		}
		if len(log.entries) > keep {
			for _, e := range log.entries[:len(log.entries)-keep] {
				drop[e.ID] = struct{}{}
			}
		}
	case in.BeforeSeq > 0:
		for _, e := range log.entries {
			if e.Seq < in.BeforeSeq {
				drop[e.ID] = struct{}{}
			}
		}
	case in.MaxBytes > 0:
		cur := conv.StorageBytes
		for _, e := range log.entries {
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
	for _, e := range log.entries {
		if _, rm := drop[e.ID]; rm {
			freed += e.StorageBytes
		}
	}
	dropped, err := s.compactLogLocked(convID, log, drop)
	if err != nil {
		return nil, err
	}
	attachments := s.dropAttachmentsLocked(dropped)
	s.recomputeConversationLocked(convID)

	if len(dropped) > 0 {
		s.appendAuditLocked("conversation_pruned", "", "admin",
			fmt.Sprintf("Pruned %d message(s) / %d attachment(s) (%d bytes) from %s", len(dropped), attachments, freed, convID))
		if err := s.saveLocked(); err != nil {
			return nil, err
		}
	}

	return &PruneConversationResult{
		ConversationID:     convID,
		DeletedMessages:    len(dropped),
		DeletedAttachments: attachments,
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
