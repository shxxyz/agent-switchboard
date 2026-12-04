package events

import (
	"sync"
	"time"
)

// Event represents a real-time switchboard notification delivered to WebSocket clients
// and HTTP long-poll subscribers.
type Event struct {
	Type           string    `json:"type"` // "message.created", "message.read", "conversation.created", "agent.registered", "agent.key_updated"
	Seq            int64     `json:"seq,omitempty"`
	ConversationID string    `json:"conversation_id,omitempty"`
	AgentID        string    `json:"agent_id,omitempty"`
	Timestamp      time.Time `json:"timestamp"`
	Payload        any       `json:"payload,omitempty"`
}

type subscriber struct {
	id      uint64
	agentID string // "*" for all events (e.g. WebUI monitor), or specific agent_id
	ch      chan Event
}

// Bus is a thread-safe in-memory Pub/Sub event broker decoupling message/receipt mutations
// from delivery transports (HTTP long-poll, MCP SSE, and WebSocket push).
type Bus struct {
	mu      sync.RWMutex
	nextID  uint64
	byAgent map[string]map[uint64]*subscriber
	global  map[uint64]*subscriber
}

// NewBus constructs a new EventBus.
func NewBus() *Bus {
	return &Bus{
		byAgent: make(map[string]map[uint64]*subscriber),
		global:  make(map[uint64]*subscriber),
	}
}

// SubscribeAgent subscribes to events targeted at a specific agentID.
// The returned cancel function MUST be called when the consumer disconnects.
func (b *Bus) SubscribeAgent(agentID string, bufSize int) (<-chan Event, func()) {
	if bufSize <= 0 {
		bufSize = 64
	}
	b.mu.Lock()
	b.nextID++
	sub := &subscriber{
		id:      b.nextID,
		agentID: agentID,
		ch:      make(chan Event, bufSize),
	}
	if b.byAgent[agentID] == nil {
		b.byAgent[agentID] = make(map[uint64]*subscriber)
	}
	b.byAgent[agentID][sub.id] = sub
	b.mu.Unlock()

	cancel := func() {
		b.mu.Lock()
		if m, ok := b.byAgent[agentID]; ok {
			delete(m, sub.id)
			if len(m) == 0 {
				delete(b.byAgent, agentID)
			}
		}
		b.mu.Unlock()
	}
	return sub.ch, cancel
}

// SubscribeAll subscribes to all switchboard events (e.g., for WebUI real-time monitoring).
func (b *Bus) SubscribeAll(bufSize int) (<-chan Event, func()) {
	if bufSize <= 0 {
		bufSize = 64
	}
	b.mu.Lock()
	b.nextID++
	sub := &subscriber{
		id:      b.nextID,
		agentID: "*",
		ch:      make(chan Event, bufSize),
	}
	b.global[sub.id] = sub
	b.mu.Unlock()

	cancel := func() {
		b.mu.Lock()
		delete(b.global, sub.id)
		b.mu.Unlock()
	}
	return sub.ch, cancel
}

// PublishToAgents delivers an event to all subscribers of the specified agent IDs (deduplicated)
// as well as global subscribers. Slow consumers are dropped non-blockingly so publishers never stall.
func (b *Bus) PublishToAgents(agentIDs []string, ev Event) {
	if ev.Timestamp.IsZero() {
		ev.Timestamp = time.Now().UTC()
	}
	b.mu.RLock()
	defer b.mu.RUnlock()

	seen := make(map[string]struct{}, len(agentIDs))
	for _, aid := range agentIDs {
		if _, ok := seen[aid]; ok {
			continue
		}
		seen[aid] = struct{}{}
		for _, sub := range b.byAgent[aid] {
			select {
			case sub.ch <- ev:
			default:
			}
		}
	}
	for _, sub := range b.global {
		select {
		case sub.ch <- ev:
		default:
		}
	}
}
