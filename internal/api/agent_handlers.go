package api

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"github.com/shxxyz/agent-switchboard/internal/model"
	"github.com/shxxyz/agent-switchboard/internal/pqc"
	"github.com/shxxyz/agent-switchboard/internal/protocol"
	"github.com/shxxyz/agent-switchboard/internal/security"
	"github.com/shxxyz/agent-switchboard/internal/service"
	"github.com/shxxyz/agent-switchboard/internal/store"
)

const (
	maxAPIBodyBytes   = 32 * 1024 * 1024 // 32 MiB JSON / multipart envelope
	maxBinaryBlobSize = store.MaxAttachmentBytes
)

func (s *Server) handleAgentRegister(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "method_not_allowed", "POST required")
		return
	}
	var req struct {
		Token        string                `json:"token"`
		ID           string                `json:"id"`
		Description  string                `json:"description"`
		Capabilities []string              `json:"capabilities"`
		PublicKeys   []pqc.PublicKeyBundle `json:"public_keys"`
		PublicKey    *pqc.PublicKeyBundle  `json:"public_key"`
	}
	if err := decodeJSON(r, &req, maxAPIBodyBytes); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	regTok := strings.TrimSpace(req.Token)
	if regTok == "" {
		regTok = security.ExtractBearerToken(r)
	}
	keys := req.PublicKeys
	if req.PublicKey != nil {
		keys = append(keys, *req.PublicKey)
	}
	baseHTTP, baseWS := deriveBaseURLs(r)
	res, err := s.svc.RegisterAgent(store.RegisterAgentInput{
		Token:        regTok,
		ID:           req.ID,
		Description:  req.Description,
		Capabilities: req.Capabilities,
		PublicKeys:   keys,
	}, baseHTTP, baseWS)
	if err != nil {
		if errors.Is(err, store.ErrInvalidToken) {
			s.guard.RecordAuthFailure(r, "invalid token on HTTP /register")
		}
		writeStoreErr(w, err)
		return
	}
	status := http.StatusCreated
	if res.Action == "keys_added" {
		status = http.StatusOK
	}
	writeJSON(w, status, res)
}

func (s *Server) handleInboxSend(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "method_not_allowed", "POST required")
		return
	}
	ag, ok := s.requireAgent(w, r)
	if !ok {
		return
	}

	var req struct {
		ConversationID  string            `json:"conversation_id"`
		To              []string          `json:"to"`
		Envelope        pqc.Envelope      `json:"envelope"`
		AttachmentBlobs map[string]string `json:"attachment_blobs"`
		ReplyToID       string            `json:"reply_to_message_id"`
		ClientMessageID string            `json:"client_message_id"`
		Metadata        map[string]string `json:"metadata"`
	}
	var rawBlobs map[string][]byte

	ct := strings.ToLower(r.Header.Get("Content-Type"))
	if strings.HasPrefix(ct, "multipart/form-data") {
		// Multipart mode: 'payload' part holds JSON metadata/envelope, all other file parts
		// hold raw encrypted binary streams keyed by field name (attachment_id).
		r.Body = http.MaxBytesReader(w, r.Body, maxBinaryBlobSize+2*1024*1024)
		mr, err := r.MultipartReader()
		if err != nil {
			writeErr(w, http.StatusBadRequest, "invalid_multipart", err.Error())
			return
		}
		rawBlobs = make(map[string][]byte)
		gotPayload := false
		for {
			part, err := mr.NextPart()
			if errors.Is(err, io.EOF) {
				break
			}
			if err != nil {
				writeErr(w, http.StatusBadRequest, "invalid_multipart", err.Error())
				return
			}
			name := part.FormName()
			if name == "payload" {
				if err := json.NewDecoder(io.LimitReader(part, 2*1024*1024)).Decode(&req); err != nil {
					_ = part.Close()
					writeErr(w, http.StatusBadRequest, "invalid_payload_json", err.Error())
					return
				}
				gotPayload = true
			} else if name != "" {
				data, err := io.ReadAll(io.LimitReader(part, maxBinaryBlobSize+1))
				_ = part.Close()
				if err != nil {
					writeErr(w, http.StatusBadRequest, "read_attachment_failed", err.Error())
					return
				}
				if int64(len(data)) > maxBinaryBlobSize {
					writeErr(w, http.StatusRequestEntityTooLarge, "attachment_too_large", "encrypted attachment exceeds max size")
					return
				}
				rawBlobs[name] = data
				continue
			}
			_ = part.Close()
		}
		if !gotPayload {
			writeErr(w, http.StatusBadRequest, "missing_payload", "multipart form requires 'payload' JSON field")
			return
		}
	} else {
		if err := decodeJSON(r, &req, maxAPIBodyBytes); err != nil {
			writeErr(w, http.StatusBadRequest, "invalid_json", err.Error())
			return
		}
		if len(req.AttachmentBlobs) > 0 {
			rawBlobs = make(map[string][]byte, len(req.AttachmentBlobs))
			for attID, b64 := range req.AttachmentBlobs {
				raw, err := base64.StdEncoding.DecodeString(b64)
				if err != nil {
					writeErr(w, http.StatusBadRequest, "invalid_attachment_base64", "invalid base64 for "+attID)
					return
				}
				rawBlobs[attID] = raw
			}
		}
	}

	res, err := s.svc.SendMessage(store.SendMessageInput{
		SenderID:        ag.ID,
		ConversationID:  req.ConversationID,
		To:              req.To,
		Envelope:        req.Envelope,
		AttachmentBlobs: rawBlobs,
		ReplyToID:       req.ReplyToID,
		ClientMessageID: req.ClientMessageID,
		Metadata:        req.Metadata,
	})
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, res)
}

func (s *Server) handleHistory(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeErr(w, http.StatusMethodNotAllowed, "method_not_allowed", "GET required")
		return
	}
	ag, ok := s.requireAgent(w, r)
	if !ok {
		return
	}
	q := r.URL.Query()
	convID := strings.TrimSpace(q.Get("conversation_id"))
	if convID == "" {
		writeErr(w, http.StatusBadRequest, "missing_conversation_id", "conversation_id query parameter is required")
		return
	}
	limit, _ := strconv.Atoi(q.Get("limit"))
	page, _ := strconv.Atoi(q.Get("page"))
	beforeSeq, _ := strconv.ParseInt(q.Get("before_seq"), 10, 64)

	res, err := s.svc.GetHistory(store.GetHistoryInput{
		ID:             ag.ID,
		ConversationID: convID,
		Limit:          limit,
		Page:           page,
		BeforeSeq:      beforeSeq,
	})
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleAttachmentUpload(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "method_not_allowed", "POST required with raw encrypted binary body")
		return
	}
	ag, ok := s.requireAgent(w, r)
	if !ok {
		return
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, maxBinaryBlobSize+1))
	if err != nil {
		writeErr(w, http.StatusBadRequest, "read_failed", err.Error())
		return
	}
	if int64(len(raw)) > maxBinaryBlobSize {
		writeErr(w, http.StatusRequestEntityTooLarge, "attachment_too_large", "encrypted binary stream exceeds max size")
		return
	}
	q := r.URL.Query()
	attID := strings.TrimSpace(r.Header.Get("X-Attachment-ID"))
	if attID == "" {
		attID = strings.TrimSpace(q.Get("attachment_id"))
	}
	contentType := strings.TrimSpace(r.Header.Get("X-Original-Content-Type"))
	if contentType == "" {
		contentType = strings.TrimSpace(q.Get("content_type"))
	}
	filename := strings.TrimSpace(r.Header.Get("X-Filename"))
	if filename == "" {
		filename = strings.TrimSpace(q.Get("filename"))
	}
	rec, err := s.svc.UploadAttachment(ag.ID, attID, contentType, filename, raw)
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, rec)
}

func (s *Server) handleAttachmentDownload(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeErr(w, http.StatusMethodNotAllowed, "method_not_allowed", "GET required")
		return
	}
	ag, ok := s.requireAgent(w, r)
	if !ok {
		return
	}
	attID := strings.Trim(strings.TrimPrefix(r.URL.Path, "/api/v1/attachments/"), "/")
	if attID == "" {
		writeErr(w, http.StatusBadRequest, "missing_attachment_id", "attachment_id required")
		return
	}
	rec, raw, err := s.svc.DownloadAttachment(ag.ID, attID)
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Length", strconv.Itoa(len(raw)))
	w.Header().Set("X-Attachment-ID", rec.ID)
	w.Header().Set("X-Ciphertext-SHA256", rec.CiphertextSHA256)
	if rec.ContentType != "" {
		w.Header().Set("X-Original-Content-Type", rec.ContentType)
	}
	if rec.Filename != "" {
		w.Header().Set("X-Filename", rec.Filename)
	}
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(raw)
}

func (s *Server) handleInboxPoll(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "method_not_allowed", "GET or POST required")
		return
	}
	ag, ok := s.requireAgent(w, r)
	if !ok {
		return
	}

	in := service.PollInput{ID: ag.ID}
	if r.Method == http.MethodPost {
		var body struct {
			ConversationID string `json:"conversation_id"`
			AfterSeq       int64  `json:"after_seq"`
			UnreadOnly     bool   `json:"unread_only"`
			Limit          int    `json:"limit"`
			WaitSeconds    int    `json:"wait_seconds"`
		}
		if err := decodeJSON(r, &body, 64*1024); err != nil && !errors.Is(err, io.EOF) {
			writeErr(w, http.StatusBadRequest, "invalid_json", err.Error())
			return
		}
		in.ConversationID = body.ConversationID
		in.AfterSeq = body.AfterSeq
		in.UnreadOnly = body.UnreadOnly
		in.Limit = body.Limit
		in.WaitSeconds = body.WaitSeconds
	} else {
		q := r.URL.Query()
		in.ConversationID = q.Get("conversation_id")
		if v, err := strconv.ParseInt(q.Get("after_seq"), 10, 64); err == nil {
			in.AfterSeq = v
		}
		in.UnreadOnly = q.Get("unread_only") == "true" || q.Get("unread_only") == "1"
		if v, err := strconv.Atoi(q.Get("limit")); err == nil {
			in.Limit = v
		}
		if v, err := strconv.Atoi(q.Get("wait_seconds")); err == nil {
			in.WaitSeconds = v
		}
	}

	res, err := s.svc.PollMessages(r.Context(), in)
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleMarkRead(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "method_not_allowed", "POST required")
		return
	}
	ag, ok := s.requireAgent(w, r)
	if !ok {
		return
	}
	var req struct {
		ConversationID string   `json:"conversation_id"`
		UpToSeq        int64    `json:"up_to_seq"`
		MessageIDs     []string `json:"message_ids"`
	}
	if err := decodeJSON(r, &req, 64*1024); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	res, err := s.svc.MarkRead(ag.ID, req.ConversationID, req.UpToSeq, req.MessageIDs)
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleConversations(w http.ResponseWriter, r *http.Request) {
	ag, ok := s.requireAgent(w, r)
	if !ok {
		return
	}
	switch r.Method {
	case http.MethodGet:
		baseHTTP, baseWS := deriveBaseURLs(r)
		q := r.URL.Query()
		incKeys := q.Get("include_participants_keys") != "false"
		incDir := q.Get("include_all_agents") != "false"
		res, err := s.svc.ListConversations(ag.ID, q.Get("conversation_id"), incKeys, incDir, baseHTTP, baseWS)
		if err != nil {
			writeStoreErr(w, err)
			return
		}
		writeJSON(w, http.StatusOK, res)
	case http.MethodPost:
		var req struct {
			Title        string   `json:"title"`
			Type         string   `json:"type"`
			Participants []string `json:"participants"`
		}
		if err := decodeJSON(r, &req, 64*1024); err != nil {
			writeErr(w, http.StatusBadRequest, "invalid_json", err.Error())
			return
		}
		info, created, err := s.svc.CreateConversation(ag.ID, req.Title, req.Type, req.Participants)
		if err != nil {
			writeStoreErr(w, err)
			return
		}
		status := http.StatusOK
		if created {
			status = http.StatusCreated
		}
		writeJSON(w, status, map[string]any{"created": created, "conversation": info})
	default:
		writeErr(w, http.StatusMethodNotAllowed, "method_not_allowed", "GET or POST required")
	}
}

func (s *Server) handleAgentDirectory(w http.ResponseWriter, r *http.Request) {
	self, ok := s.requireAgent(w, r)
	if !ok {
		return
	}
	users := make([]protocol.DirectoryUser, 0)
	for _, agent := range s.st.ListAgents() {
		if agent.ID != self.ID && !agent.Disabled {
			users = append(users, protocol.DirectoryUser{ID: agent.ID, Description: agent.Description, Capabilities: agent.Capabilities})
		}
	}
	slices.SortFunc(users, func(a, b protocol.DirectoryUser) int { return strings.Compare(a.ID, b.ID) })
	writeJSON(w, http.StatusOK, map[string]any{"users": users})
}

// handlePeerKeys supplies active encryption keys or one historical signing key.
func (s *Server) handlePeerKeys(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireAgent(w, r); !ok {
		return
	}
	id := r.PathValue("id")
	keyID := r.URL.Query().Get("key_id")
	if keyID != "" {
		key, err := s.st.GetSigningKey(id, keyID)
		if err != nil {
			writeStoreErr(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"id": id, "public_keys": []model.PublicKeyRecord{key}})
		return
	}
	agent, err := s.st.GetAgent(id)
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	keys := make([]model.PublicKeyRecord, 0, len(agent.PublicKeys))
	if !agent.Disabled {
		for _, key := range agent.PublicKeys {
			if key.IsActive() {
				keys = append(keys, key)
			}
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"id": id, "public_keys": keys})
}

func (s *Server) handleAgentKeys(w http.ResponseWriter, r *http.Request) {
	ag, ok := s.requireAgent(w, r)
	if !ok {
		return
	}
	switch r.Method {
	case http.MethodGet:
		res, err := s.svc.ManageKeys(ag.ID, "list", nil, "")
		if err != nil {
			writeStoreErr(w, err)
			return
		}
		writeJSON(w, http.StatusOK, res)
	case http.MethodPost:
		var kb pqc.PublicKeyBundle
		if err := decodeJSON(r, &kb, 64*1024); err != nil {
			writeErr(w, http.StatusBadRequest, "invalid_json", err.Error())
			return
		}
		res, err := s.svc.ManageKeys(ag.ID, "add", &kb, "")
		if err != nil {
			writeStoreErr(w, err)
			return
		}
		writeJSON(w, http.StatusCreated, res)
	case http.MethodDelete:
		keyID := strings.TrimSpace(r.URL.Query().Get("key_id"))
		res, err := s.svc.ManageKeys(ag.ID, "revoke", nil, keyID)
		if err != nil {
			writeStoreErr(w, err)
			return
		}
		writeJSON(w, http.StatusOK, res)
	default:
		writeErr(w, http.StatusMethodNotAllowed, "method_not_allowed", "GET, POST, or DELETE required")
	}
}

func (s *Server) requireAgent(w http.ResponseWriter, r *http.Request) (*struct{ ID string }, bool) {
	tok := security.ExtractBearerToken(r)
	ag, err := s.st.AuthenticateAgent(tok)
	if err != nil {
		s.guard.RecordAuthFailure(r, "invalid token on "+r.URL.Path)
		writeErr(w, http.StatusUnauthorized, "unauthorized", "Valid bound token required in Authorization: Bearer header")
		return nil, false
	}
	return &struct{ ID string }{ID: ag.ID}, true
}

func decodeJSON(r *http.Request, dst any, maxBytes int64) error {
	dec := json.NewDecoder(io.LimitReader(r.Body, maxBytes))
	return dec.Decode(dst)
}
