package events

import (
	"time"

	"github.com/shxxyz/agent-switchboard/internal/model"
)

func MessageCreated(msg *model.Message) Event {
	return Event{Type: "message.created", Seq: msg.Seq, ConversationID: msg.ConversationID,
		ID: msg.SenderID, Timestamp: msg.CreatedAt, Payload: msg}
}

func MessageRead(convID, id string, seq int64, remaining int, at time.Time) Event {
	return Event{Type: "message.read", Seq: seq, ConversationID: convID, ID: id, Timestamp: at,
		Payload: map[string]any{"conversation_id": convID, "id": id, "last_read_seq": seq, "unread_remaining": remaining}}
}

func ConversationCreated(conv *model.Conversation) Event {
	return Event{Type: "conversation.created", ConversationID: conv.ID, ID: conv.CreatedBy, Timestamp: conv.CreatedAt, Payload: conv}
}

func AgentRegistered(agent *model.Agent) Event {
	return Event{Type: "agent.registered", ID: agent.ID, Timestamp: agent.CreatedAt,
		Payload: map[string]any{"id": agent.ID, "key_count": len(agent.PublicKeys)}}
}

func AgentKeyUpdated(id, operation, keyID string, at time.Time) Event {
	return Event{Type: "agent.key_updated", ID: id, Timestamp: at,
		Payload: map[string]any{"id": id, "operation": operation, "key_id": keyID}}
}
