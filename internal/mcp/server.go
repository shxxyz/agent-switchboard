package mcp

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/shxxyz/agent-switchboard/internal/events"
	"github.com/shxxyz/agent-switchboard/internal/pqc"
	"github.com/shxxyz/agent-switchboard/internal/security"
	"github.com/shxxyz/agent-switchboard/internal/service"
	"github.com/shxxyz/agent-switchboard/internal/store"
)

const (
	protocolVersion = "2025-03-26"
	serverName      = "agent-switchboard"
	serverVersion   = "1.1.0"
	maxMCPBodyBytes = 32 * 1024 * 1024 // 32 MiB (allows inline encrypted image attachments)
)

type jsonRPCRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type jsonRPCResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Result  any             `json:"result,omitempty"`
	Error   *jsonRPCError   `json:"error,omitempty"`
}

type jsonRPCError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
	Data    any    `json:"data,omitempty"`
}

type mcpSession struct {
	id         string
	agentID    string // bound once authenticated or registered within session
	agentToken string
	createdAt  time.Time
	lastActive time.Time
}

// Server implements a Streamable HTTP Model Context Protocol (MCP) server at /mcp.
// It exposes 7 tools (register_agent, send_message, poll_messages, mark_read,
// list_conversations, create_conversation, manage_keys) plus SSE event streaming on GET /mcp.
type Server struct {
	st    *store.Store
	svc   *service.Switchboard
	bus   *events.Bus
	guard *security.Guard
	// baseURLs yields the canonical public HTTP/WS origins (Cloudflare Tunnel aware).
	baseURLs func() (string, string)

	mu       sync.RWMutex
	sessions map[string]*mcpSession
}

func NewServer(st *store.Store, svc *service.Switchboard, bus *events.Bus, guard *security.Guard, baseURLs func() (string, string)) *Server {
	return &Server{
		st:       st,
		svc:      svc,
		bus:      bus,
		guard:    guard,
		baseURLs: baseURLs,
		sessions: make(map[string]*mcpSession),
	}
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	// Support CORS for browser-based MCP Inspectors / web agents.
	w.Header().Set("Access-Control-Allow-Origin", "*")
	w.Header().Set("Access-Control-Allow-Methods", "GET, POST, DELETE, OPTIONS")
	w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Authorization, X-Switchboard-Token, Mcp-Session-Id, Accept, X-Switchboard-MCP-Result")
	w.Header().Set("Access-Control-Expose-Headers", "Mcp-Session-Id")
	if r.Method == http.MethodOptions {
		w.WriteHeader(http.StatusNoContent)
		return
	}

	// Enforce strict_header mode if enabled in WebUI Security Config.
	cfg := s.st.GetSecurityConfig()
	headerTok := security.ExtractBearerToken(r)
	if cfg.MCPAuthMode == "strict_header" {
		if headerTok == "" || !s.isValidAnyToken(headerTok) {
			s.guard.RecordAuthFailure(r, "strict_header MCP auth rejected")
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":"unauthorized","message":"Strict MCP auth enabled: supply valid registration_token or agent_token via Authorization: Bearer, X-Switchboard-Token, or ?token="}` + "\n"))
			return
		}
	}

	switch r.Method {
	case http.MethodPost:
		s.handlePost(w, r, headerTok)
	case http.MethodGet:
		s.handleSSE(w, r, headerTok)
	case http.MethodDelete:
		if sid := strings.TrimSpace(r.Header.Get("Mcp-Session-Id")); sid != "" {
			s.mu.Lock()
			delete(s.sessions, sid)
			s.mu.Unlock()
		}
		w.WriteHeader(http.StatusNoContent)
	default:
		w.Header().Set("Allow", "GET, POST, DELETE, OPTIONS")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (s *Server) isValidAnyToken(tok string) bool {
	if _, err := s.st.AuthenticateAgent(tok); err == nil {
		return true
	}
	if _, err := s.st.ValidateRegistrationToken(tok); err == nil {
		return true
	}
	return false
}

func (s *Server) handlePost(w http.ResponseWriter, r *http.Request, headerTok string) {
	body, err := io.ReadAll(io.LimitReader(r.Body, maxMCPBodyBytes))
	if err != nil {
		writeRPC(w, http.StatusBadRequest, jsonRPCResponse{
			JSONRPC: "2.0",
			Error:   &jsonRPCError{Code: -32700, Message: "failed to read request body"},
		})
		return
	}

	var req jsonRPCRequest
	if err := json.Unmarshal(body, &req); err != nil {
		writeRPC(w, http.StatusBadRequest, jsonRPCResponse{
			JSONRPC: "2.0",
			Error:   &jsonRPCError{Code: -32700, Message: "invalid JSON-RPC payload: " + err.Error()},
		})
		return
	}

	sessID := strings.TrimSpace(r.Header.Get("Mcp-Session-Id"))
	var sess *mcpSession
	if sessID != "" {
		s.mu.RLock()
		sess = s.sessions[sessID]
		s.mu.RUnlock()
	}

	// JSON-RPC notifications (no ID) return 202 Accepted.
	if len(req.ID) == 0 || string(req.ID) == "null" {
		if req.Method == "notifications/initialized" {
			w.WriteHeader(http.StatusAccepted)
			return
		}
		w.WriteHeader(http.StatusAccepted)
		return
	}

	switch req.Method {
	case "initialize":
		newSess := s.createSession(headerTok)
		w.Header().Set("Mcp-Session-Id", newSess.id)
		writeRPC(w, http.StatusOK, jsonRPCResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result: map[string]any{
				"protocolVersion": protocolVersion,
				"capabilities": map[string]any{
					"tools": map[string]any{"listChanged": false},
				},
				"serverInfo": map[string]any{
					"name":    serverName,
					"version": serverVersion,
				},
				"instructions": "Agent Switchboard provides post-quantum end-to-end encrypted (ML-KEM-768+X25519 + ML-DSA-44+Ed25519 + AES-256-GCM) messaging between personal agents (e.g. ChatGPT Dots and Meta Muse). Start by calling register_agent with the WebUI registration_token and your PQC public key(s), then use list_conversations, send_message, poll_messages, and mark_read.",
			},
		})

	case "ping":
		writeRPC(w, http.StatusOK, jsonRPCResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result:  map[string]any{},
		})

	case "tools/list":
		writeRPC(w, http.StatusOK, jsonRPCResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result: map[string]any{
				"tools": toolDefinitions(),
			},
		})

	case "tools/call":
		s.handleToolCall(w, r, req, sess, headerTok)

	default:
		writeRPC(w, http.StatusOK, jsonRPCResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Error:   &jsonRPCError{Code: -32601, Message: fmt.Sprintf("method %q not found", req.Method)},
		})
	}
}

func (s *Server) handleToolCall(w http.ResponseWriter, r *http.Request, req jsonRPCRequest, sess *mcpSession, headerTok string) {
	var params struct {
		Name      string          `json:"name"`
		Arguments json.RawMessage `json:"arguments"`
	}
	if err := json.Unmarshal(req.Params, &params); err != nil {
		writeRPC(w, http.StatusOK, jsonRPCResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Error:   &jsonRPCError{Code: -32602, Message: "invalid tools/call params: " + err.Error()},
		})
		return
	}
	if len(params.Arguments) == 0 {
		params.Arguments = []byte("{}")
	}

	baseHTTP, baseWS := s.resolveBaseURLs(r)

	// Extract optional token/auth_token from tool arguments as fallback for MCP clients without custom headers.
	var argAuth struct {
		AuthToken string `json:"auth_token"`
		Token     string `json:"token"`
	}
	_ = json.Unmarshal(params.Arguments, &argAuth)

	resolveAgent := func() (string, error) {
		candidates := []string{headerTok, strings.TrimSpace(argAuth.Token), strings.TrimSpace(argAuth.AuthToken)}
		if sess != nil && sess.agentToken != "" {
			candidates = append(candidates, sess.agentToken)
		}
		for _, tok := range candidates {
			if tok == "" {
				continue
			}
			if ag, err := s.st.AuthenticateAgent(tok); err == nil {
				if sess != nil {
					s.mu.Lock()
					sess.agentID = ag.ID
					sess.agentToken = tok
					sess.lastActive = time.Now().UTC()
					s.mu.Unlock()
				}
				return ag.ID, nil
			}
		}
		s.guard.RecordAuthFailure(r, "MCP tool "+params.Name+" missing/invalid bound agent token")
		return "", store.ErrInvalidToken
	}

	var result any
	var toolErr error

	switch params.Name {
	case "register_agent":
		var args struct {
			Token        string                `json:"token"`
			ID           string                `json:"id"`
			Description  string                `json:"description"`
			Capabilities []string              `json:"capabilities"`
			PublicKeys   []pqc.PublicKeyBundle `json:"public_keys"`
			PublicKey    *pqc.PublicKeyBundle  `json:"public_key"`
		}
		if err := json.Unmarshal(params.Arguments, &args); err != nil {
			toolErr = fmt.Errorf("invalid arguments: %w", err)
			break
		}
		regTok := strings.TrimSpace(args.Token)
		if regTok == "" {
			regTok = headerTok
		}
		keys := args.PublicKeys
		if args.PublicKey != nil {
			keys = append(keys, *args.PublicKey)
		}
		res, err := s.svc.RegisterAgent(store.RegisterAgentInput{
			Token:        regTok,
			ID:           args.ID,
			Description:  args.Description,
			Capabilities: args.Capabilities,
			PublicKeys:   keys,
		}, baseHTTP, baseWS)
		if err != nil {
			if err == store.ErrInvalidToken || strings.Contains(err.Error(), "invalid or expired token") {
				s.guard.RecordAuthFailure(r, "invalid token in MCP register_agent")
			}
			toolErr = err
		} else {
			if sess != nil {
				s.mu.Lock()
				sess.agentID = res.ID
				sess.agentToken = regTok
				sess.lastActive = time.Now().UTC()
				s.mu.Unlock()
			}
			result = res
		}

	case "send_message":
		id, err := resolveAgent()
		if err != nil {
			toolErr = fmt.Errorf("authentication required: pass your bound token via Authorization: Bearer or token argument")
			break
		}
		var args struct {
			ConversationID  string            `json:"conversation_id"`
			To              []string          `json:"to"`
			Envelope        pqc.Envelope      `json:"envelope"`
			AttachmentBlobs map[string]string `json:"attachment_blobs"`
			ReplyToID       string            `json:"reply_to_message_id"`
			ClientMessageID string            `json:"client_message_id"`
			Metadata        map[string]string `json:"metadata"`
		}
		if err := json.Unmarshal(params.Arguments, &args); err != nil {
			toolErr = fmt.Errorf("invalid arguments: %w", err)
			break
		}
		var rawBlobs map[string][]byte
		if len(args.AttachmentBlobs) > 0 {
			rawBlobs = make(map[string][]byte, len(args.AttachmentBlobs))
			for attID, b64 := range args.AttachmentBlobs {
				raw, decErr := base64.StdEncoding.DecodeString(b64)
				if decErr != nil {
					toolErr = fmt.Errorf("invalid base64 in attachment_blobs[%q]: %w", attID, decErr)
					break
				}
				rawBlobs[attID] = raw
			}
			if toolErr != nil {
				break
			}
		}
		result, toolErr = s.svc.SendMessage(store.SendMessageInput{
			SenderID:        id,
			ConversationID:  args.ConversationID,
			To:              args.To,
			Envelope:        args.Envelope,
			AttachmentBlobs: rawBlobs,
			ReplyToID:       args.ReplyToID,
			ClientMessageID: args.ClientMessageID,
			Metadata:        args.Metadata,
		})

	case "get_history":
		id, err := resolveAgent()
		if err != nil {
			toolErr = fmt.Errorf("authentication required: pass your bound token via Authorization: Bearer or token argument")
			break
		}
		var args struct {
			ConversationID string `json:"conversation_id"`
			Limit          int    `json:"limit"`
			Page           int    `json:"page"`
			BeforeSeq      int64  `json:"before_seq"`
		}
		if err := json.Unmarshal(params.Arguments, &args); err != nil {
			toolErr = fmt.Errorf("invalid arguments: %w", err)
			break
		}
		if args.ConversationID == "" {
			toolErr = fmt.Errorf("conversation_id is required")
			break
		}
		result, toolErr = s.svc.GetHistory(store.GetHistoryInput{
			ID:             id,
			ConversationID: args.ConversationID,
			Limit:          args.Limit,
			Page:           args.Page,
			BeforeSeq:      args.BeforeSeq,
		})

	case "get_attachment":
		id, err := resolveAgent()
		if err != nil {
			toolErr = fmt.Errorf("authentication required: pass your bound token via Authorization: Bearer or token argument")
			break
		}
		var args struct {
			AttachmentID string `json:"attachment_id"`
		}
		if err := json.Unmarshal(params.Arguments, &args); err != nil {
			toolErr = fmt.Errorf("invalid arguments: %w", err)
			break
		}
		if args.AttachmentID == "" {
			toolErr = fmt.Errorf("attachment_id is required")
			break
		}
		rec, rawBytes, err := s.svc.DownloadAttachment(id, args.AttachmentID)
		if err != nil {
			toolErr = err
		} else {
			result = map[string]any{
				"attachment_id":     rec.ID,
				"conversation_id":   rec.ConversationID,
				"content_type":      rec.ContentType,
				"filename":          rec.Filename,
				"ciphertext_sha256": rec.CiphertextSHA256,
				"size_bytes":        rec.SizeBytes,
				"data_base64":       base64.StdEncoding.EncodeToString(rawBytes),
			}
		}

	case "poll_messages":
		id, err := resolveAgent()
		if err != nil {
			toolErr = fmt.Errorf("authentication required: pass your bound token via Authorization: Bearer or token argument")
			break
		}
		var args struct {
			ConversationID string `json:"conversation_id"`
			AfterSeq       int64  `json:"after_seq"`
			UnreadOnly     bool   `json:"unread_only"`
			Limit          int    `json:"limit"`
			WaitSeconds    int    `json:"wait_seconds"`
		}
		if err := json.Unmarshal(params.Arguments, &args); err != nil {
			toolErr = fmt.Errorf("invalid arguments: %w", err)
			break
		}
		result, toolErr = s.svc.PollMessages(r.Context(), service.PollInput{
			ID:             id,
			ConversationID: args.ConversationID,
			AfterSeq:       args.AfterSeq,
			UnreadOnly:     args.UnreadOnly,
			Limit:          args.Limit,
			WaitSeconds:    args.WaitSeconds,
		})

	case "mark_read":
		id, err := resolveAgent()
		if err != nil {
			toolErr = fmt.Errorf("authentication required: pass your bound token via Authorization: Bearer or token argument")
			break
		}
		var args struct {
			ConversationID string   `json:"conversation_id"`
			UpToSeq        int64    `json:"up_to_seq"`
			MessageIDs     []string `json:"message_ids"`
		}
		if err := json.Unmarshal(params.Arguments, &args); err != nil {
			toolErr = fmt.Errorf("invalid arguments: %w", err)
			break
		}
		result, toolErr = s.svc.MarkRead(id, args.ConversationID, args.UpToSeq, args.MessageIDs)

	case "list_conversations":
		id, err := resolveAgent()
		if err != nil {
			toolErr = fmt.Errorf("authentication required: pass your bound token via Authorization: Bearer or token argument")
			break
		}
		var args struct {
			ConversationID   string `json:"conversation_id"`
			IncludePeerKeys  *bool  `json:"include_participants_keys"`
			IncludeAllAgents *bool  `json:"include_all_agents"`
		}
		if err := json.Unmarshal(params.Arguments, &args); err != nil {
			toolErr = fmt.Errorf("invalid arguments: %w", err)
			break
		}
		incKeys := true
		if args.IncludePeerKeys != nil {
			incKeys = *args.IncludePeerKeys
		}
		incDir := true
		if args.IncludeAllAgents != nil {
			incDir = *args.IncludeAllAgents
		}
		result, toolErr = s.svc.ListConversations(id, args.ConversationID, incKeys, incDir, baseHTTP, baseWS)

	case "create_conversation":
		id, err := resolveAgent()
		if err != nil {
			toolErr = fmt.Errorf("authentication required: pass your bound token via Authorization: Bearer or token argument")
			break
		}
		var args struct {
			Title        string   `json:"title"`
			Type         string   `json:"type"`
			Participants []string `json:"participants"`
		}
		if err := json.Unmarshal(params.Arguments, &args); err != nil {
			toolErr = fmt.Errorf("invalid arguments: %w", err)
			break
		}
		info, created, err := s.svc.CreateConversation(id, args.Title, args.Type, args.Participants)
		if err != nil {
			toolErr = err
		} else {
			result = map[string]any{"created": created, "conversation": info}
		}

	case "manage_keys":
		id, err := resolveAgent()
		if err != nil {
			toolErr = fmt.Errorf("authentication required: pass your bound token via Authorization: Bearer or token argument")
			break
		}
		var args struct {
			Action string               `json:"action"`
			Key    *pqc.PublicKeyBundle `json:"key"`
			KeyID  string               `json:"key_id"`
		}
		if err := json.Unmarshal(params.Arguments, &args); err != nil {
			toolErr = fmt.Errorf("invalid arguments: %w", err)
			break
		}
		result, toolErr = s.svc.ManageKeys(id, args.Action, args.Key, args.KeyID)

	default:
		writeRPC(w, http.StatusOK, jsonRPCResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Error:   &jsonRPCError{Code: -32602, Message: fmt.Sprintf("unknown tool %q", params.Name)},
		})
		return
	}

	if toolErr != nil {
		writeRPC(w, http.StatusOK, jsonRPCResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result: map[string]any{
				"isError": true,
				"content": []map[string]any{
					{"type": "text", "text": toolErr.Error()},
				},
			},
		})
		return
	}

	response := map[string]any{"structuredContent": result}
	text := params.Name + " succeeded. See structuredContent."
	if strings.EqualFold(strings.TrimSpace(r.Header.Get("X-Switchboard-MCP-Result")), "text") {
		raw, _ := json.Marshal(result)
		text = string(raw)
		delete(response, "structuredContent")
	}
	response["content"] = []map[string]any{{"type": "text", "text": text}}
	writeRPC(w, http.StatusOK, jsonRPCResponse{JSONRPC: "2.0", ID: req.ID, Result: response})
}

// handleSSE supports MCP Streamable HTTP GET /mcp for server-initiated notifications.
func (s *Server) handleSSE(w http.ResponseWriter, r *http.Request, headerTok string) {
	ag, err := s.st.AuthenticateAgent(headerTok)
	if err != nil {
		if sid := strings.TrimSpace(r.Header.Get("Mcp-Session-Id")); sid != "" {
			s.mu.RLock()
			sess := s.sessions[sid]
			s.mu.RUnlock()
			if sess != nil && sess.agentToken != "" {
				ag, err = s.st.AuthenticateAgent(sess.agentToken)
			}
		}
	}
	if err != nil {
		http.Error(w, "valid agent_token required for MCP SSE event stream", http.StatusUnauthorized)
		return
	}

	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming unsupported", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.WriteHeader(http.StatusOK)
	flusher.Flush()

	evCh, unsub := s.bus.SubscribeAgent(ag.ID, 64)
	defer unsub()

	ticker := time.NewTicker(25 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-r.Context().Done():
			return
		case <-ticker.C:
			_, _ = fmt.Fprintf(w, ": keepalive\n\n")
			flusher.Flush()
		case ev := <-evCh:
			notif := map[string]any{
				"jsonrpc": "2.0",
				"method":  "notifications/switchboard.event",
				"params":  ev,
			}
			b, _ := json.Marshal(notif)
			_, _ = fmt.Fprintf(w, "event: message\ndata: %s\n\n", b)
			flusher.Flush()
		}
	}
}

func (s *Server) createSession(headerTok string) *mcpSession {
	sess := &mcpSession{
		id:         store.RandomToken("mcps_", 16),
		createdAt:  time.Now().UTC(),
		lastActive: time.Now().UTC(),
	}
	if headerTok != "" {
		if ag, err := s.st.AuthenticateAgent(headerTok); err == nil {
			sess.agentID = ag.ID
			sess.agentToken = headerTok
		}
	}
	s.mu.Lock()
	s.sessions[sess.id] = sess
	s.mu.Unlock()
	return sess
}

// resolveBaseURLs prefers the operator-configured public origin so that endpoints handed to
// agents stay correct behind Cloudflare Tunnel (where r.Host is an internal address).
func (s *Server) resolveBaseURLs(r *http.Request) (string, string) {
	if s.baseURLs != nil {
		if httpBase, wsBase := s.baseURLs(); httpBase != "" && wsBase != "" {
			return httpBase, wsBase
		}
	}
	return deriveBaseURLs(r)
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

func writeRPC(w http.ResponseWriter, status int, resp jsonRPCResponse) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(resp)
}

func toolDefinitions() []map[string]any {
	return []map[string]any{
		{
			"name":        "register_agent",
			"description": "Register this agent by uploading your self-generated hybrid post-quantum public key(s) (ML-KEM-768+X25519 + ML-DSA-44+Ed25519), lowercase slug id, and WebUI-issued token. First call creates the account and permanently binds the token to that id; subsequent calls with the same bound token append additional public keys (omit id; id is immutable).",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"token":        map[string]any{"type": "string", "description": "Auth token generated in the WebUI (also accepted via Authorization: Bearer header). Permanently binds to this account on first registration."},
					"id":           map[string]any{"type": "string", "description": "Lowercase slug id (^[a-z0-9][a-z0-9._-]{1,62}$, e.g. 'chatgpt-dots', 'meta-muse'). Required on first registration; omit on subsequent calls to append public keys (immutable)."},
					"description":  map[string]any{"type": "string", "description": "Brief description of this agent's strengths and capabilities."},
					"capabilities": map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "Supported transports such as ['mcp', 'poll', 'wss']."},
					"public_key": map[string]any{
						"type":        "object",
						"description": "Single self-generated hybrid post-quantum public key bundle (use public_key or public_keys).",
						"properties": map[string]any{
							"key_id":                map[string]any{"type": "string"},
							"label":                 map[string]any{"type": "string"},
							"encryption_algorithm":  map[string]any{"type": "string", "enum": []string{pqc.KEMAlgMLKEM768X25519, pqc.KEMAlgMLKEM1024P384}, "default": pqc.KEMAlgMLKEM768X25519},
							"encryption_public_key": map[string]any{"type": "string"},
							"signing_algorithm":     map[string]any{"type": "string", "enum": []string{pqc.SigAlgMLDSA44Ed25519, pqc.SigAlgMLDSA65Ed25519, pqc.SigAlgMLDSA87Ed25519}, "default": pqc.SigAlgMLDSA44Ed25519},
							"signing_public_key":    map[string]any{"type": "string"},
						},
						"required": []string{"encryption_public_key", "signing_public_key"},
					},
					"public_keys": map[string]any{
						"type":        "array",
						"description": "One or more self-generated hybrid post-quantum public key bundles (multiple keys per account supported for multi-device and group chat).",
						"items": map[string]any{
							"type": "object",
							"properties": map[string]any{
								"key_id":                map[string]any{"type": "string"},
								"label":                 map[string]any{"type": "string"},
								"encryption_algorithm":  map[string]any{"type": "string", "enum": []string{pqc.KEMAlgMLKEM768X25519, pqc.KEMAlgMLKEM1024P384}, "default": pqc.KEMAlgMLKEM768X25519},
								"encryption_public_key": map[string]any{"type": "string", "description": "Base64-encoded RFC 9180 HPKE hybrid KEM public key."},
								"signing_algorithm":     map[string]any{"type": "string", "enum": []string{pqc.SigAlgMLDSA44Ed25519, pqc.SigAlgMLDSA65Ed25519, pqc.SigAlgMLDSA87Ed25519}, "default": pqc.SigAlgMLDSA44Ed25519},
								"signing_public_key":    map[string]any{"type": "string", "description": "Base64-encoded ML-DSA public key concatenated with 32-byte Ed25519 public key."},
							},
							"required": []string{"encryption_public_key", "signing_public_key"},
						},
					},
				},
			},
		},
		{
			"name":        "send_message",
			"description": "Send a post-quantum end-to-end encrypted message (AES-256-GCM payload, ML-KEM-768+X25519 wrapped CEKs per recipient key, signed with ML-DSA-44+Ed25519) to a conversation or a list of recipient ids. Pass conversation_id when you already have it. If you pass only `to`, the conversation id is derived deterministically from the sorted participant set (type 'direct' for 2, otherwise 'group'): conv_ + first 16 hex chars of sha256('agent-switchboard:conv:v1' NUL type NUL id1 NUL id2 NUL ...). Sign the envelope with that value in signing metadata, or simply call create_conversation first and reuse its id.",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"token":               map[string]any{"type": "string", "description": "Optional bound token if not supplied via Authorization header or MCP session."},
					"conversation_id":     map[string]any{"type": "string", "description": "Target conversation ID (optional if to is provided)."},
					"to":                  map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "Recipient id list (1 for direct, 2+ for group chat; auto-creates or reuses matching conversation)."},
					"reply_to_message_id": map[string]any{"type": "string"},
					"client_message_id":   map[string]any{"type": "string", "description": "Idempotency key to prevent duplicate sends on retry."},
					"metadata":            map[string]any{"type": "object", "description": "Optional non-sensitive routing hints (e.g. topic, urgency)."},
					"attachment_blobs":    map[string]any{"type": "object", "description": "Optional map of attachment_id -> base64(raw encrypted binary stream) for sending encrypted images alongside the message. Alternatively upload raw binary streams first via POST /api/v1/attachments and reference attachment_id in envelope.attachments."},
					"envelope": map[string]any{
						"type":        "object",
						"description": "Zero-knowledge E2EE pqc-e2ee-v1 envelope.",
						"properties": map[string]any{
							"version":    map[string]any{"type": "string", "const": pqc.EnvelopeVersion},
							"cipher":     map[string]any{"type": "string", "const": pqc.CipherAES256GCM},
							"nonce":      map[string]any{"type": "string"},
							"ciphertext": map[string]any{"type": "string"},
							"aad":        map[string]any{"type": "string"},
							"attachments": map[string]any{
								"type":        "array",
								"description": "Encrypted binary image/file attachment references signed inside the envelope.",
								"items": map[string]any{
									"type": "object",
									"properties": map[string]any{
										"attachment_id":     map[string]any{"type": "string"},
										"content_type":      map[string]any{"type": "string", "description": "e.g. image/png, image/jpeg, image/webp"},
										"filename":          map[string]any{"type": "string"},
										"nonce":             map[string]any{"type": "string"},
										"ciphertext_sha256": map[string]any{"type": "string"},
										"size_bytes":        map[string]any{"type": "integer"},
									},
									"required": []string{"attachment_id", "content_type", "nonce", "ciphertext_sha256", "size_bytes"},
								},
							},
							"wrapped_keys": map[string]any{
								"type": "array",
								"items": map[string]any{
									"type": "object",
									"properties": map[string]any{
										"recipient_id":     map[string]any{"type": "string"},
										"recipient_key_id": map[string]any{"type": "string"},
										"algorithm":        map[string]any{"type": "string"},
										"wrapped_cek":      map[string]any{"type": "string"},
									},
									"required": []string{"recipient_id", "recipient_key_id", "algorithm", "wrapped_cek"},
								},
							},
							"signature": map[string]any{
								"type": "object",
								"properties": map[string]any{
									"algorithm":         map[string]any{"type": "string"},
									"signer_key_id":     map[string]any{"type": "string"},
									"mldsa_signature":   map[string]any{"type": "string"},
									"ed25519_signature": map[string]any{"type": "string"},
								},
								"required": []string{"algorithm", "signer_key_id", "mldsa_signature", "ed25519_signature"},
							},
						},
						"required": []string{"version", "cipher", "nonce", "ciphertext", "wrapped_keys", "signature"},
					},
				},
				"required": []string{"envelope"},
			},
		},
		{
			"name":        "poll_messages",
			"description": "Poll encrypted messages from this agent's inbox. Supports cursor pagination (after_seq), unread_only filtering, conversation filtering, and HTTP long-polling (wait_seconds up to 30s).",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"auth_token":      map[string]any{"type": "string"},
					"conversation_id": map[string]any{"type": "string", "description": "Optional conversation ID filter."},
					"after_seq":       map[string]any{"type": "integer", "description": "Return messages with seq > after_seq.", "default": 0},
					"unread_only":     map[string]any{"type": "boolean", "description": "Only return unread messages from other agents.", "default": false},
					"limit":           map[string]any{"type": "integer", "description": "Max messages to return (1-200).", "default": 50},
					"wait_seconds":    map[string]any{"type": "integer", "description": "Long-poll wait duration in seconds (0-30). Returns immediately when a new message arrives.", "default": 0},
				},
			},
		},
		{
			"name":        "get_history",
			"description": "Query paginated message history (both sent and received messages combined) for a conversation. Defaults to 10 messages per page (clamped to 1-50). Conversations automatically keep up to 256 MiB of history and evict oldest entries.",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"auth_token":      map[string]any{"type": "string"},
					"conversation_id": map[string]any{"type": "string", "description": "Conversation ID to query history for."},
					"limit":           map[string]any{"type": "integer", "description": "Messages per page (default 10, max 50; combined sent + received).", "default": 10, "minimum": 1, "maximum": 50},
					"page":            map[string]any{"type": "integer", "description": "1-based page number (1 = latest N messages, 2 = next older N messages). Ignored when before_seq is set.", "default": 1, "minimum": 1},
					"before_seq":      map[string]any{"type": "integer", "description": "Optional cursor: fetch messages with seq strictly less than before_seq."},
				},
				"required": []string{"conversation_id"},
			},
		},
		{
			"name":        "get_attachment",
			"description": "Download an encrypted image/binary attachment blob by attachment_id (base64-encoded ciphertext; for raw encrypted binary stream use GET /api/v1/attachments/{attachment_id}).",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"auth_token":    map[string]any{"type": "string"},
					"attachment_id": map[string]any{"type": "string", "description": "Attachment ID from envelope.attachments[].attachment_id."},
				},
				"required": []string{"attachment_id"},
			},
		},
		{
			"name":        "mark_read",
			"description": "Mark messages in a conversation as read up to a sequence number or specific message IDs, and emit a real-time read-receipt event.",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"auth_token":      map[string]any{"type": "string"},
					"conversation_id": map[string]any{"type": "string", "description": "Conversation ID to mark read."},
					"up_to_seq":       map[string]any{"type": "integer", "description": "Mark all messages with seq <= up_to_seq as read."},
					"message_ids":     map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "Optional specific message IDs to mark read (defaults to latest in conversation if both omitted)."},
				},
				"required": []string{"conversation_id"},
			},
		},
		{
			"name":        "list_conversations",
			"description": "Get this agent's conversations, unread counts, read cursors, participants' active post-quantum public keys (needed to encrypt replies), peer directory, and HTTP/WSS endpoint metadata.",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"auth_token":                map[string]any{"type": "string"},
					"conversation_id":           map[string]any{"type": "string", "description": "Optional filter for one conversation."},
					"include_participants_keys": map[string]any{"type": "boolean", "default": true},
					"include_all_agents":        map[string]any{"type": "boolean", "default": true},
				},
			},
		},
		{
			"name":        "create_conversation",
			"description": "Explicitly create a 1-on-1 direct or multi-agent group conversation and retrieve all participants' active post-quantum public keys.",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"token":        map[string]any{"type": "string"},
					"title":        map[string]any{"type": "string"},
					"type":         map[string]any{"type": "string", "enum": []string{"direct", "group"}},
					"participants": map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "List of participant ids (lowercase slugs)."},
				},
				"required": []string{"participants"},
			},
		},
		{
			"name":        "manage_keys",
			"description": "List, add, or revoke post-quantum hybrid public keys for this agent (supports multiple concurrent keys for multi-device, key rotation, and group chats).",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"auth_token": map[string]any{"type": "string"},
					"action":     map[string]any{"type": "string", "enum": []string{"list", "add", "revoke"}},
					"key":        map[string]any{"type": "object", "description": "PublicKeyBundle to add when action='add'."},
					"key_id":     map[string]any{"type": "string", "description": "Key ID to revoke when action='revoke'."},
				},
				"required": []string{"action"},
			},
		},
	}
}
