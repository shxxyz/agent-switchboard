package api

import (
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"net/http"
	"strings"
	"time"

	"github.com/shxxyz/agent-switchboard/internal/events"
	"github.com/shxxyz/agent-switchboard/internal/mcp"
	"github.com/shxxyz/agent-switchboard/internal/security"
	"github.com/shxxyz/agent-switchboard/internal/service"
	"github.com/shxxyz/agent-switchboard/internal/store"
	"github.com/shxxyz/agent-switchboard/internal/webhook"
	"github.com/shxxyz/agent-switchboard/internal/webui"
	"github.com/shxxyz/agent-switchboard/internal/ws"
)

// Server wires together two physically separated HTTP handlers for dual-port isolation:
//   - PublicHandler (default :8080, exposed via Cloudflare Tunnel): MCP + Agent HTTP API + WSS + binary attachments,
//     protected by fast 429 rate limiting and IP blacklisting. NEVER serves WebUI or /admin/api/*.
//   - AdminHandler (default :8081, bound to 127.0.0.1 only): WebUI console + /admin/api/*,
//     never exposed to the public internet and never blocked by public rate limits.
type Server struct {
	st                   *store.Store
	bus                  *events.Bus
	webhooks             *webhook.Dispatcher
	guard                *security.Guard
	adminAuth            *security.AdminAuth
	wsHub                *ws.Hub
	svc                  *service.Switchboard
	defaultPublicBaseURL string
	publicHandler        http.Handler
	adminHandler         http.Handler
}

type ServerOptions struct {
	PublicBaseURL string
	DisableMCP    bool
}

func NewServer(st *store.Store, adminAuth *security.AdminAuth, options ServerOptions) *Server {
	bus := events.NewBus()
	guard := security.NewGuard(st)
	wsHub := ws.NewHub(st, bus, guard)
	svc := service.New(st, bus, wsHub, options.DisableMCP)

	defaultPublicBaseURL := strings.TrimRight(strings.TrimSpace(options.PublicBaseURL), "/")
	if defaultPublicBaseURL == "" {
		defaultPublicBaseURL = "http://127.0.0.1:8080"
	}

	s := &Server{
		st:                   st,
		bus:                  bus,
		webhooks:             webhook.New(),
		guard:                guard,
		adminAuth:            adminAuth,
		wsHub:                wsHub,
		svc:                  svc,
		defaultPublicBaseURL: defaultPublicBaseURL,
	}
	// --- 1. Public Agent / MCP / WSS Router (Exposed to Cloudflare Tunnel) ---
	publicMux := http.NewServeMux()
	publicMux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{
			"status":  "ok",
			"service": "agent-switchboard-public",
			"time":    time.Now().UTC(),
		})
	})

	// Unified MCP Endpoint (Streamable HTTP + SSE)
	if !options.DisableMCP {
		publicMux.Handle("/mcp", mcp.NewServer(st, svc, bus, guard, s.publicBaseURLs))
	}

	// WebSocket real-time event stream (wss:// behind Cloudflare Tunnel)
	wsHandler := wsHub.Handler(func(id, convID string, seq int64, ids []string) {
		_, _ = svc.MarkRead(id, convID, seq, ids)
	})
	publicMux.Handle("/ws", wsHandler)
	publicMux.Handle("/api/v1/ws", wsHandler)

	// Direct Agent HTTP REST API + Raw Encrypted Binary Attachments
	publicMux.HandleFunc("/api/v1/agents/register", s.handleAgentRegister)
	publicMux.HandleFunc("GET /api/v1/agents", s.handleAgentDirectory)
	publicMux.HandleFunc("GET /api/v1/agents/{id}/keys", s.handlePeerKeys)
	publicMux.HandleFunc("/api/v1/inbox/send", s.handleInboxSend)
	publicMux.HandleFunc("/api/v1/inbox/poll", s.handleInboxPoll)
	publicMux.HandleFunc("/api/v1/history", s.handleHistory)
	publicMux.HandleFunc("/api/v1/messages/read", s.handleMarkRead)
	publicMux.HandleFunc("/api/v1/conversations", s.handleConversations)
	publicMux.HandleFunc("/api/v1/keys", s.handleAgentKeys)
	publicMux.HandleFunc("/api/v1/attachments", s.handleAttachmentUpload)
	publicMux.HandleFunc("/api/v1/attachments/", s.handleAttachmentDownload)

	// Explicit 404 on "/" so the public port never reveals or serves the WebUI.
	publicMux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		writeErr(w, http.StatusNotFound, "not_found", "Agent Switchboard public MCP/API port; WebUI is isolated on the private admin port.")
	})

	// Wrap ALL public traffic with ultra-fast IP Blacklist & 429 Rate Limiter Guard!
	s.publicHandler = guard.Middleware(publicMux)

	// --- 2. Private Admin / WebUI Router (Local-only port, NOT exposed to public internet) ---
	adminMux := http.NewServeMux()
	adminMux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{
			"status":  "ok",
			"service": "agent-switchboard-admin",
			"time":    time.Now().UTC(),
		})
	})

	// WebUI Admin Auth
	adminMux.HandleFunc("/admin/api/login", s.handleAdminLogin)
	adminMux.HandleFunc("/admin/api/logout", s.handleAdminLogout)
	adminMux.HandleFunc("/admin/api/me", s.handleAdminMe)

	// WebUI Protected Admin API
	adminMux.HandleFunc("/admin/api/overview", s.requireAdmin(s.handleAdminOverview))
	adminMux.HandleFunc("/admin/api/tokens", s.requireAdmin(s.handleAdminTokens))
	adminMux.HandleFunc("/admin/api/tokens/", s.requireAdmin(s.handleAdminTokenAction))
	adminMux.HandleFunc("/admin/api/agents", s.requireAdmin(s.handleAdminAgents))
	adminMux.HandleFunc("/admin/api/agents/", s.requireAdmin(s.handleAdminAgentAction))
	adminMux.HandleFunc("/admin/api/conversations", s.requireAdmin(s.handleAdminConversations))
	adminMux.HandleFunc("/admin/api/conversations/", s.requireAdmin(s.handleAdminConversationMessages))
	adminMux.HandleFunc("/admin/api/security/config", s.requireAdmin(s.handleAdminSecurityConfig))
	adminMux.HandleFunc("/admin/api/security/blacklist", s.requireAdmin(s.handleAdminBlacklist))
	adminMux.HandleFunc("/admin/api/security/blacklist/", s.requireAdmin(s.handleAdminBlacklistItem))
	adminMux.HandleFunc("/admin/api/webhook", s.requireAdmin(s.handleAdminWebhook))
	adminMux.HandleFunc("/admin/api/webhook/test", s.requireAdmin(s.handleAdminWebhookTest))
	adminMux.HandleFunc("/admin/api/events", s.requireAdmin(s.handleAdminEvents))

	// Embedded WebUI static files
	staticSub, _ := fs.Sub(webui.StaticFS, "static")
	fileServer := http.FileServer(http.FS(staticSub))
	adminMux.Handle("/", noStore(securityHeadersMiddleware(fileServer)))

	s.adminHandler = noStore(http.NewCrossOriginProtection().Handler(adminMux))
	return s
}

// noStore keeps operator console responses out of any cache.
func noStore(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store, max-age=0")
		next.ServeHTTP(w, r)
	})
}

// PublicHandler returns the HTTP handler for the public-facing MCP / Agent API / WSS port.
func (s *Server) PublicHandler() http.Handler {
	return s.publicHandler
}

// AdminHandler returns the HTTP handler for the local-only WebUI / Admin API port.
func (s *Server) AdminHandler() http.Handler {
	return s.adminHandler
}

func (s *Server) Guard() *security.Guard {
	return s.guard
}

func (s *Server) publicBaseURLs() (httpBase, wsBase string) {
	cfg := s.st.GetSecurityConfig()
	base := strings.TrimRight(strings.TrimSpace(cfg.PublicBaseURL), "/")
	if base == "" {
		base = s.defaultPublicBaseURL
	}
	wsBase = base
	if strings.HasPrefix(base, "https://") {
		wsBase = "wss://" + strings.TrimPrefix(base, "https://")
	} else if strings.HasPrefix(base, "http://") {
		wsBase = "ws://" + strings.TrimPrefix(base, "http://")
	}
	return base, wsBase
}

func securityHeadersMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")
		next.ServeHTTP(w, r)
	})
}

func deriveBaseURLs(r *http.Request) (httpBase, wsBase string) {
	scheme := "http"
	if r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https") {
		scheme = "https"
	}
	host := r.Host
	if host == "" {
		host = "localhost:8080"
	}
	wsScheme := "ws"
	if scheme == "https" {
		wsScheme = "wss"
	}
	return scheme + "://" + host, wsScheme + "://" + host
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func writeErr(w http.ResponseWriter, status int, code, msg string) {
	writeJSON(w, status, map[string]any{
		"error":   code,
		"message": msg,
	})
}

func writeStoreErr(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, store.ErrIDImmutable):
		writeErr(w, http.StatusConflict, "id_immutable", err.Error())
	case errors.Is(err, store.ErrTokenAlreadyBound):
		writeErr(w, http.StatusConflict, "token_already_bound", err.Error())
	case errors.Is(err, store.ErrInvalidToken):
		writeErr(w, http.StatusUnauthorized, "invalid_token", err.Error())
	case errors.Is(err, store.ErrForbidden):
		writeErr(w, http.StatusForbidden, "forbidden", err.Error())
	case errors.Is(err, store.ErrNotFound):
		writeErr(w, http.StatusNotFound, "not_found", err.Error())
	case errors.Is(err, store.ErrRecipientKeys):
		writeErr(w, http.StatusConflict, "recipient_keys_changed", err.Error())
	case errors.Is(err, store.ErrMessageReplay):
		writeErr(w, http.StatusConflict, "message_replay", err.Error())
	case errors.Is(err, store.ErrAlreadyExists):
		writeErr(w, http.StatusConflict, "already_exists", err.Error())
	case errors.Is(err, store.ErrSignatureInvalid):
		writeErr(w, http.StatusBadRequest, "signature_invalid", err.Error())
	case errors.Is(err, store.ErrInvalidArgument):
		writeErr(w, http.StatusBadRequest, "invalid_argument", err.Error())
	default:
		writeErr(w, http.StatusInternalServerError, "internal_error", err.Error())
	}
}

func (s *Server) StartWebhooks(ctx context.Context) <-chan struct{} {
	return s.webhooks.Start(ctx, s.st)
}
