package ws

import (
	"encoding/json"
	"net/http"
	"strconv"
	"sync"
	"time"

	"github.com/shxxyz/agent-switchboard/internal/events"
	"github.com/shxxyz/agent-switchboard/internal/security"
	"github.com/shxxyz/agent-switchboard/internal/store"
)

// Hub manages live WebSocket (wss:// behind Cloudflare Tunnel) connections for agents.
// Even while current Personal Agent platforms rely on HTTP polling, this provides a full
// production-grade real-time event notification interface ready for immediate or future adoption.
type Hub struct {
	st    *store.Store
	bus   *events.Bus
	guard *security.Guard

	mu          sync.RWMutex
	activeCount map[string]int // agent_id -> active WS connection count
}

func NewHub(st *store.Store, bus *events.Bus, guard *security.Guard) *Hub {
	return &Hub{
		st:          st,
		bus:         bus,
		guard:       guard,
		activeCount: make(map[string]int),
	}
}

// IsAgentConnected reports whether an agent currently has at least one live WebSocket session.
func (h *Hub) IsAgentConnected(agentID string) bool {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return h.activeCount[agentID] > 0
}

// TotalConnections returns total live WebSocket sessions across all agents.
func (h *Hub) TotalConnections() int {
	h.mu.RLock()
	defer h.mu.RUnlock()
	total := 0
	for _, c := range h.activeCount {
		total += c
	}
	return total
}

type wsClientCommand struct {
	Action         string   `json:"action"` // "ping", "resume", "mark_read"
	AfterSeq       int64    `json:"after_seq,omitempty"`
	ConversationID string   `json:"conversation_id,omitempty"`
	UpToSeq        int64    `json:"up_to_seq,omitempty"`
	MessageIDs     []string `json:"message_ids,omitempty"`
}

// ServeHTTP handles GET /api/v1/ws (and /ws) WebSocket upgrades authenticated by agent_token.
func (h *Hub) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	token := security.ExtractBearerToken(r)
	ag, err := h.st.AuthenticateAgent(token)
	if err != nil {
		h.guard.RecordAuthFailure(r, "invalid agent token on websocket upgrade")
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"error":"unauthorized","message":"Valid agent_token required for WebSocket connection"}` + "\n"))
		return
	}

	conn, err := Upgrade(w, r)
	if err != nil {
		return
	}
	defer conn.Close()

	h.mu.Lock()
	h.activeCount[ag.ID]++
	h.mu.Unlock()
	defer func() {
		h.mu.Lock()
		h.activeCount[ag.ID]--
		if h.activeCount[ag.ID] <= 0 {
			delete(h.activeCount, ag.ID)
		}
		h.mu.Unlock()
	}()

	h.st.TouchAgentSeen(ag.ID)
	evCh, unsub := h.bus.SubscribeAgent(ag.ID, 128)
	defer unsub()

	sendJSON := func(v any) error {
		b, err := json.Marshal(v)
		if err != nil {
			return err
		}
		return conn.WriteText(b)
	}

	// Send initial welcome frame.
	_ = sendJSON(events.Event{
		Type:      "system.connected",
		AgentID:   ag.ID,
		Timestamp: time.Now().UTC(),
		Payload: map[string]any{
			"agent_id":     ag.ID,
			"display_name": ag.DisplayName,
			"protocol":     "agent-switchboard-ws-v1",
		},
	})

	// Optional replay on connect via ?after_seq=N
	if afterStr := r.URL.Query().Get("after_seq"); afterStr != "" {
		if afterSeq, err := strconv.ParseInt(afterStr, 10, 64); err == nil && afterSeq >= 0 {
			if res, err := h.st.PollMessages(store.PollMessagesInput{
				AgentID:  ag.ID,
				AfterSeq: afterSeq,
				Limit:    100,
			}); err == nil {
				for _, m := range res.Messages {
					_ = sendJSON(events.Event{
						Type:           "message.created",
						Seq:            m.Seq,
						ConversationID: m.ConversationID,
						AgentID:        m.SenderAgentID,
						Timestamp:      m.CreatedAt,
						Payload:        m,
					})
				}
			}
		}
	}

	done := make(chan struct{})
	// Reader goroutine handles client commands (ping, resume, mark_read) & detects disconnect.
	go func() {
		defer close(done)
		for {
			_ = conn.SetReadDeadline(time.Now().Add(90 * time.Second))
			op, data, err := conn.ReadMessage()
			if err != nil {
				return
			}
			if op != OpText {
				continue
			}
			var cmd wsClientCommand
			if err := json.Unmarshal(data, &cmd); err != nil {
				continue
			}
			h.st.TouchAgentSeen(ag.ID)
			switch cmd.Action {
			case "ping":
				_ = sendJSON(events.Event{Type: "system.pong", Timestamp: time.Now().UTC()})
			case "resume":
				if res, err := h.st.PollMessages(store.PollMessagesInput{
					AgentID:        ag.ID,
					ConversationID: cmd.ConversationID,
					AfterSeq:       cmd.AfterSeq,
					Limit:          100,
				}); err == nil {
					for _, m := range res.Messages {
						_ = sendJSON(events.Event{
							Type:           "message.created",
							Seq:            m.Seq,
							ConversationID: m.ConversationID,
							AgentID:        m.SenderAgentID,
							Timestamp:      m.CreatedAt,
							Payload:        m,
						})
					}
				}
			case "mark_read":
				if cmd.ConversationID != "" {
					if cursor, rem, conv, err := h.st.MarkRead(ag.ID, cmd.ConversationID, cmd.UpToSeq, cmd.MessageIDs); err == nil {
						h.bus.PublishToAgents(conv.Participants, events.Event{
							Type:           "message.read",
							Seq:            cursor,
							ConversationID: conv.ID,
							AgentID:        ag.ID,
							Timestamp:      time.Now().UTC(),
							Payload: map[string]any{
								"conversation_id":  conv.ID,
								"agent_id":         ag.ID,
								"last_read_seq":    cursor,
								"unread_remaining": rem,
							},
						})
					}
				}
			}
		}
	}()

	ticker := time.NewTicker(25 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-done:
			return
		case ev := <-evCh:
			if err := sendJSON(ev); err != nil {
				return
			}
		case <-ticker.C:
			if err := conn.WritePing(); err != nil {
				return
			}
		}
	}
}
