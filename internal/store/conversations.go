package store

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/shxxyz/agent-switchboard/internal/events"
	"github.com/shxxyz/agent-switchboard/internal/model"
	"github.com/shxxyz/agent-switchboard/internal/protocol"
)

// CreateOrGetConversation resolves or creates a conversation for the given participant set.
// A direct conversation is keyed by its participant pair, so the two agents always share one room.
func (s *Store) CreateOrGetConversation(creatorID, title, convType string, participantIDs []string) (*model.Conversation, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	set := make(map[string]struct{}, len(participantIDs)+1)
	if creatorID != "" {
		set[creatorID] = struct{}{}
	}
	for _, id := range participantIDs {
		id = strings.TrimSpace(id)
		if id != "" {
			set[id] = struct{}{}
		}
	}
	if len(set) < 2 {
		return nil, false, fmt.Errorf("%w: a conversation needs at least 2 distinct participants", ErrInvalidArgument)
	}

	participants := make([]string, 0, len(set))
	for id := range set {
		if _, ok := s.state.Agents[id]; !ok {
			return nil, false, fmt.Errorf("%w: participant %q not found", ErrNotFound, id)
		}
		participants = append(participants, id)
	}
	sort.Strings(participants)

	if convType == "" {
		convType = "direct"
		if len(participants) > 2 {
			convType = "group"
		}
	}
	if convType != "direct" && convType != "group" {
		return nil, false, fmt.Errorf("%w: type must be 'direct' or 'group'", ErrInvalidArgument)
	}
	if len(participants) > 2 && convType == "direct" {
		convType = "group"
	}

	// Deterministic id => same participant set always maps to the same room, and a sender
	// that omits conversation_id can still sign a transcript the server will accept.
	convID := protocol.ConversationIDFor(participants)
	if existing, ok := s.state.Conversations[convID]; ok {
		return cloneConversation(existing), false, nil
	}

	now := time.Now().UTC()
	if title == "" {
		title = strings.Join(participants, " ↔ ")
	}
	conv := &model.Conversation{
		ID:              convID,
		Type:            convType,
		Title:           strings.TrimSpace(title),
		Participants:    participants,
		ReadCursors:     make(map[string]int64, len(participants)),
		MaxStorageBytes: s.maxConversationBytes,
		CreatedAt:       now,
		CreatedBy:       creatorID,
	}
	s.state.Conversations[conv.ID] = conv
	s.changed("conversation", conv.ID, conv)
	s.indexFor(conv.ID)
	s.queueWebhook(events.ConversationCreated(conv))
	s.appendAuditLocked("conversation_created", "", creatorID, fmt.Sprintf("Created %s %s (%s)", convType, conv.ID, title))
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

func (s *Store) ListConversationsForAgent(id string) []*model.Conversation {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]*model.Conversation, 0)
	for _, c := range s.state.Conversations {
		if id == "" || containsString(c.Participants, id) {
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

func (s *Store) UnreadCountForAgent(convID, id string) int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.unreadCountLocked(convID, id)
}

// unreadCountLocked counts messages newer than the reader's cursor, excluding their own.
func (s *Store) unreadCountLocked(convID, id string) int {
	conv, ok := s.state.Conversations[convID]
	if !ok {
		return 0
	}
	index := s.indexes[convID]
	if index == nil {
		return 0
	}
	cursor := conv.ReadCursors[id]
	start := sort.Search(len(index.entries), func(i int) bool { return index.entries[i].Seq > cursor })
	count := 0
	for _, e := range index.entries[start:] {
		if e.SenderID != id {
			count++
		}
	}
	return count
}
