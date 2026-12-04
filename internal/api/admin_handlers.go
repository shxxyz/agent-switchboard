package api

import (
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/shxxyz/agent-switchboard/internal/model"
	"github.com/shxxyz/agent-switchboard/internal/security"
	"github.com/shxxyz/agent-switchboard/internal/service"
	"github.com/shxxyz/agent-switchboard/internal/store"
)

func (s *Server) handleAdminLogin(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "method_not_allowed", "POST required")
		return
	}
	var req struct {
		Password string `json:"password"`
	}
	if err := decodeJSON(r, &req, 16*1024); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	if ok, retry := s.adminAuth.AllowLogin(s.guard.ClientIP(r)); !ok {
		w.Header().Set("Retry-After", strconv.Itoa(retry))
		writeErr(w, http.StatusTooManyRequests, "login_throttled", "Too many failed logins; try again later")
		return
	}
	if !s.adminAuth.VerifyPassword(req.Password) {
		ip := s.guard.ClientIP(r)
		s.adminAuth.RecordLoginFailure(ip)
		writeErr(w, http.StatusUnauthorized, "invalid_credentials", "Invalid admin password")
		return
	}
	s.adminAuth.ResetLoginFailures(s.guard.ClientIP(r))
	sessTok, exp := s.adminAuth.CreateSession()
	secureCookie := r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https")
	http.SetCookie(w, &http.Cookie{
		Name:     security.AdminCookieName,
		Value:    sessTok,
		Path:     "/",
		Expires:  exp,
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
		Secure:   secureCookie,
	})
	s.st.RecordAudit("admin_login", s.guard.ClientIP(r), "admin", "Admin signed in to WebUI")
	writeJSON(w, http.StatusOK, map[string]any{"authenticated": true, "expires_at": exp})
}

func (s *Server) handleAdminLogout(w http.ResponseWriter, r *http.Request) {
	if cookie, err := r.Cookie(security.AdminCookieName); err == nil {
		s.adminAuth.RevokeSession(cookie.Value)
	}
	http.SetCookie(w, &http.Cookie{
		Name:     security.AdminCookieName,
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
	})
	writeJSON(w, http.StatusOK, map[string]any{"authenticated": false})
}

func (s *Server) handleAdminMe(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"authenticated": s.adminAuth.IsAuthenticated(r),
		"client_ip":     s.guard.ClientIP(r),
	})
}

func (s *Server) requireAdmin(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !s.adminAuth.IsAuthenticated(r) {
			writeErr(w, http.StatusUnauthorized, "admin_auth_required", "Please sign in to the Switchboard WebUI")
			return
		}
		next(w, r)
	}
}

func (s *Server) handleAdminOverview(w http.ResponseWriter, r *http.Request) {
	baseHTTP, baseWS := s.publicBaseURLs()
	writeJSON(w, http.StatusOK, map[string]any{
		"stats":          s.st.Stats(),
		"ws_connections": s.wsHub.TotalConnections(),
		"security":       s.guard.Metrics(),
		"endpoints":      service.DefaultEndpoints(baseHTTP, baseWS),
		"crypto_spec":    service.DefaultCryptoSpec(),
		"client_ip":      s.guard.ClientIP(r),
		"server_time":    time.Now().UTC(),
		"recent_events":  s.st.ListAuditEvents(30),
	})
}

func (s *Server) handleAdminTokens(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		writeJSON(w, http.StatusOK, map[string]any{
			"tokens": s.st.ListRegistrationTokens(),
		})
	case http.MethodPost:
		var req struct {
			Label       string `json:"label"`
			SuggestedID string `json:"suggested_id"`
			TTLSeconds  int    `json:"ttl_seconds"`
		}
		if err := decodeJSON(r, &req, 32*1024); err != nil {
			writeErr(w, http.StatusBadRequest, "invalid_json", err.Error())
			return
		}
		view, rawToken, err := s.st.CreateRegistrationToken(req.Label, req.SuggestedID, req.TTLSeconds)
		if err != nil {
			writeStoreErr(w, err)
			return
		}
		baseHTTP, _ := s.publicBaseURLs()
		idHint := view.SuggestedID
		if idHint == "" {
			idHint = "your-lowercase-slug"
		}
		writeJSON(w, http.StatusCreated, map[string]any{
			"token":     view,
			"raw_token": rawToken,
			"mcp_url":   baseHTTP + "/mcp",
			"agent_prompt": fmt.Sprintf(
				"Connect to the Agent Switchboard MCP server at %s/mcp. Generate your own hybrid post-quantum keypair locally (mlkem768-x25519 + mldsa44-ed25519), then call `register_agent` with token=%q, id=%q (lowercase slug), and your public key(s). Once registered, this token permanently binds to your id — use Authorization: Bearer %s for send_message, poll_messages, get_history, mark_read, and WSS. To add more public keys later, call `register_agent` again with the same token and omit id.",
				baseHTTP, rawToken, idHint, rawToken,
			),
		})
	default:
		writeErr(w, http.StatusMethodNotAllowed, "method_not_allowed", "GET or POST required")
	}
}

func (s *Server) handleAdminTokenAction(w http.ResponseWriter, r *http.Request) {
	rest := strings.TrimPrefix(r.URL.Path, "/admin/api/tokens/")
	parts := strings.Split(strings.Trim(rest, "/"), "/")
	if len(parts) == 0 || parts[0] == "" {
		writeErr(w, http.StatusBadRequest, "missing_id", "token_id required")
		return
	}
	id := parts[0]
	if len(parts) == 2 && parts[1] == "revoke" && r.Method == http.MethodPost {
		if err := s.st.RevokeRegistrationToken(id); err != nil {
			writeStoreErr(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"status": "revoked", "token_id": id})
		return
	}
	if len(parts) == 1 && r.Method == http.MethodDelete {
		if err := s.st.DeleteRegistrationToken(id); err != nil {
			writeStoreErr(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"status": "deleted", "token_id": id})
		return
	}
	writeErr(w, http.StatusNotFound, "not_found", "unknown token action")
}

func (s *Server) handleAdminAgents(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeErr(w, http.StatusMethodNotAllowed, "method_not_allowed", "GET required")
		return
	}
	agents := s.st.ListAgents()
	views := make([]model.AgentView, 0, len(agents))
	for _, ag := range agents {
		views = append(views, model.AgentView{
			ID:           ag.ID,
			Description:  ag.Description,
			Capabilities: ag.Capabilities,
			PublicKeys:   ag.PublicKeys,
			TokenPrefix:  ag.TokenPrefix,
			Disabled:     ag.Disabled,
			WSConnected:  s.wsHub.IsAgentConnected(ag.ID),
			CreatedAt:    ag.CreatedAt,
			UpdatedAt:    ag.UpdatedAt,
			LastSeenAt:   ag.LastSeenAt,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"agents": views})
}

func (s *Server) handleAdminAgentAction(w http.ResponseWriter, r *http.Request) {
	rest := strings.TrimPrefix(r.URL.Path, "/admin/api/agents/")
	parts := strings.Split(strings.Trim(rest, "/"), "/")
	if len(parts) == 0 || parts[0] == "" {
		writeErr(w, http.StatusBadRequest, "missing_id", "agent_id required")
		return
	}
	agentID := parts[0]

	if len(parts) == 1 && r.Method == http.MethodDelete {
		if err := s.st.DeleteAgent(agentID); err != nil {
			writeStoreErr(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"status": "deleted", "agent_id": agentID})
		return
	}

	if len(parts) == 2 && r.Method == http.MethodPost {
		switch parts[1] {
		case "disable":
			if err := s.st.SetAgentDisabled(agentID, true); err != nil {
				writeStoreErr(w, err)
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{"agent_id": agentID, "disabled": true})
			return
		case "enable":
			if err := s.st.SetAgentDisabled(agentID, false); err != nil {
				writeStoreErr(w, err)
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{"agent_id": agentID, "disabled": false})
			return
		case "rotate-token":
			raw, err := s.st.RotateAgentToken(agentID)
			if err != nil {
				writeStoreErr(w, err)
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{"agent_id": agentID, "agent_token": raw})
			return
		}
	}

	if len(parts) == 4 && parts[1] == "keys" && parts[3] == "revoke" && r.Method == http.MethodPost {
		if err := s.st.RevokeAgentKey(agentID, parts[2]); err != nil {
			writeStoreErr(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"agent_id": agentID, "key_id": parts[2], "status": "revoked"})
		return
	}

	writeErr(w, http.StatusNotFound, "not_found", "unknown agent action")
}

func (s *Server) handleAdminConversations(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		convs := s.st.ListConversationsForAgent("")
		writeJSON(w, http.StatusOK, map[string]any{"conversations": convs})
	case http.MethodPost:
		var req struct {
			Title        string   `json:"title"`
			Type         string   `json:"type"`
			Participants []string `json:"participants"`
		}
		if err := decodeJSON(r, &req, 32*1024); err != nil {
			writeErr(w, http.StatusBadRequest, "invalid_json", err.Error())
			return
		}
		conv, created, err := s.st.CreateOrGetConversation("", req.Title, req.Type, req.Participants)
		if err != nil {
			writeStoreErr(w, err)
			return
		}
		writeJSON(w, http.StatusCreated, map[string]any{"created": created, "conversation": conv})
	default:
		writeErr(w, http.StatusMethodNotAllowed, "method_not_allowed", "GET or POST required")
	}
}

func (s *Server) handleAdminConversationMessages(w http.ResponseWriter, r *http.Request) {
	rest := strings.TrimPrefix(r.URL.Path, "/admin/api/conversations/")
	parts := strings.Split(strings.Trim(rest, "/"), "/")
	if len(parts) != 2 {
		writeErr(w, http.StatusNotFound, "not_found", "expected /admin/api/conversations/{id}/messages or /prune")
		return
	}
	convID, action := parts[0], parts[1]
	switch action {
	case "messages":
		if r.Method != http.MethodGet {
			writeErr(w, http.StatusMethodNotAllowed, "method_not_allowed", "GET required")
			return
		}
		q := r.URL.Query()
		limit, _ := strconv.Atoi(q.Get("limit"))
		beforeSeq, _ := strconv.ParseInt(q.Get("before_seq"), 10, 64)
		msgs, hasMore, nextBefore, err := s.st.ListConversationMessagesPage(convID, beforeSeq, limit)
		if err != nil {
			writeStoreErr(w, err)
			return
		}
		conv, _ := s.st.GetConversation(convID)
		writeJSON(w, http.StatusOK, map[string]any{
			"conversation":    conv,
			"messages":        msgs,
			"has_more":        hasMore,
			"next_before_seq": nextBefore,
		})
	case "prune":
		if r.Method != http.MethodPost {
			writeErr(w, http.StatusMethodNotAllowed, "method_not_allowed", "POST required")
			return
		}
		var req store.PruneConversationInput
		if err := decodeJSON(r, &req, 32*1024); err != nil {
			writeErr(w, http.StatusBadRequest, "invalid_json", err.Error())
			return
		}
		res, err := s.st.PruneConversation(convID, req)
		if err != nil {
			writeStoreErr(w, err)
			return
		}
		writeJSON(w, http.StatusOK, res)
	default:
		writeErr(w, http.StatusNotFound, "not_found", "unknown conversation action")
	}
}

func (s *Server) handleAdminSecurityConfig(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		writeJSON(w, http.StatusOK, map[string]any{
			"config":    s.st.GetSecurityConfig(),
			"metrics":   s.guard.Metrics(),
			"client_ip": s.guard.ClientIP(r),
		})
	case http.MethodPut, http.MethodPost:
		var cfg model.SecurityConfig
		if err := decodeJSON(r, &cfg, 64*1024); err != nil {
			writeErr(w, http.StatusBadRequest, "invalid_json", err.Error())
			return
		}
		for _, p := range cfg.TrustedProxies {
			if err := security.ValidateIPOrCIDR(p); err != nil {
				writeErr(w, http.StatusBadRequest, "invalid_trusted_proxy", err.Error())
				return
			}
		}
		for _, a := range cfg.Allowlist {
			if err := security.ValidateIPOrCIDR(a); err != nil {
				writeErr(w, http.StatusBadRequest, "invalid_allowlist", err.Error())
				return
			}
		}
		if err := s.st.UpdateSecurityConfig(cfg); err != nil {
			writeStoreErr(w, err)
			return
		}
		s.st.RecordAudit("security_config_updated", s.guard.ClientIP(r), "admin",
			fmt.Sprintf("Updated rate limit: %.1f rps / burst %d, auto-ban=%v (%d strikes)",
				cfg.RequestsPerSecond, cfg.Burst, cfg.AutoBanEnabled, cfg.AutoBan429Threshold))
		writeJSON(w, http.StatusOK, map[string]any{"config": s.st.GetSecurityConfig()})
	default:
		writeErr(w, http.StatusMethodNotAllowed, "method_not_allowed", "GET or PUT required")
	}
}

func (s *Server) handleAdminBlacklist(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		writeJSON(w, http.StatusOK, map[string]any{
			"bans":      s.st.ListIPBans(),
			"client_ip": s.guard.ClientIP(r),
		})
	case http.MethodPost:
		var req struct {
			Target          string `json:"target"`
			Reason          string `json:"reason"`
			DurationSeconds int    `json:"duration_seconds"` // 0 = permanent
		}
		if err := decodeJSON(r, &req, 32*1024); err != nil {
			writeErr(w, http.StatusBadRequest, "invalid_json", err.Error())
			return
		}
		if err := security.ValidateIPOrCIDR(req.Target); err != nil {
			writeErr(w, http.StatusBadRequest, "invalid_target", err.Error())
			return
		}
		var exp *time.Time
		if req.DurationSeconds > 0 {
			t := time.Now().UTC().Add(time.Duration(req.DurationSeconds) * time.Second)
			exp = &t
		}
		reason := strings.TrimSpace(req.Reason)
		if reason == "" {
			reason = "Manually blacklisted via WebUI"
		}
		ban, err := s.st.UpsertIPBan(req.Target, reason, "manual", exp)
		if err != nil {
			writeStoreErr(w, err)
			return
		}
		writeJSON(w, http.StatusCreated, map[string]any{"ban": ban})
	default:
		writeErr(w, http.StatusMethodNotAllowed, "method_not_allowed", "GET or POST required")
	}
}

func (s *Server) handleAdminBlacklistItem(w http.ResponseWriter, r *http.Request) {
	id := strings.Trim(strings.TrimPrefix(r.URL.Path, "/admin/api/security/blacklist/"), "/")
	if id == "" {
		writeErr(w, http.StatusBadRequest, "missing_id", "ban id required")
		return
	}
	switch r.Method {
	case http.MethodPut:
		var req struct {
			Target          string `json:"target"`
			Reason          string `json:"reason"`
			DurationSeconds int    `json:"duration_seconds"` // 0 = permanent, <0 keep? We treat 0=permanent, >0=from now
			Permanent       bool   `json:"permanent"`
		}
		if err := decodeJSON(r, &req, 32*1024); err != nil {
			writeErr(w, http.StatusBadRequest, "invalid_json", err.Error())
			return
		}
		if req.Target != "" {
			if err := security.ValidateIPOrCIDR(req.Target); err != nil {
				writeErr(w, http.StatusBadRequest, "invalid_target", err.Error())
				return
			}
		}
		var exp *time.Time
		if !req.Permanent && req.DurationSeconds > 0 {
			t := time.Now().UTC().Add(time.Duration(req.DurationSeconds) * time.Second)
			exp = &t
		}
		ban, err := s.st.UpdateIPBan(id, req.Target, strings.TrimSpace(req.Reason), exp)
		if err != nil {
			writeStoreErr(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ban": ban})
	case http.MethodDelete:
		if err := s.st.DeleteIPBan(id); err != nil {
			writeStoreErr(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"status": "unbanned", "id": id})
	default:
		writeErr(w, http.StatusMethodNotAllowed, "method_not_allowed", "PUT or DELETE required")
	}
}

func (s *Server) handleAdminEvents(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"events": s.st.ListAuditEvents(100),
	})
}
