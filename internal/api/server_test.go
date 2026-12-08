package api

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/shxxyz/agent-switchboard/internal/events"
	"github.com/shxxyz/agent-switchboard/internal/pqc"
	"github.com/shxxyz/agent-switchboard/internal/security"
	"github.com/shxxyz/agent-switchboard/internal/store"
	"github.com/shxxyz/agent-switchboard/internal/ws"
)

func TestFullSwitchboard_DualPort_MCP_PQC_Images_History_WSS_And_DDoS(t *testing.T) {
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	adminAuth, _, err := security.NewAdminAuth(st, "super-secret-admin-pass")
	if err != nil {
		t.Fatal(err)
	}

	srv := NewServer(st, adminAuth, ServerOptions{PublicBaseURL: "https://switchboard.example.com"})
	publicTS := httptest.NewServer(srv.PublicHandler())
	defer publicTS.Close()
	adminTS := httptest.NewServer(srv.AdminHandler())
	defer adminTS.Close()

	client := &http.Client{Timeout: 5 * time.Second}

	// 1. Verify Dual-Port Isolation: WebUI/Admin MUST NOT be reachable on Public port!
	for _, path := range []string{"/", "/admin/api/overview", "/admin/api/tokens"} {
		resp, err := client.Get(publicTS.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusNotFound {
			t.Fatalf("public port %s expected 404, got %d", path, resp.StatusCode)
		}
	}

	resp, err := client.Get(adminTS.URL + "/")
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("admin WebUI expected 200, err=%v code=%d", err, resp.StatusCode)
	}
	_ = resp.Body.Close()

	// 2. WebUI generates ONLY tokens (agents generate their own keys locally!)
	adminHeaders := http.Header{"Authorization": []string{"Bearer super-secret-admin-pass"}}
	createToken := func(label, suggestedID string) string {
		body, _ := json.Marshal(map[string]any{
			"label":        label,
			"suggested_id": suggestedID,
			"ttl_seconds":  3600,
		})
		req, _ := http.NewRequest(http.MethodPost, adminTS.URL+"/admin/api/tokens", bytes.NewReader(body))
		req.Header = adminHeaders.Clone()
		req.Header.Set("Content-Type", "application/json")
		r, err := client.Do(req)
		if err != nil || r.StatusCode != http.StatusCreated {
			t.Fatalf("create token %s failed: err=%v code=%d", label, err, r.StatusCode)
		}
		defer r.Body.Close()
		var out struct {
			RawToken string `json:"raw_token"`
			MCPURL   string `json:"mcp_url"`
		}
		_ = json.NewDecoder(r.Body).Decode(&out)
		if !strings.HasPrefix(out.MCPURL, "https://switchboard.example.com/") {
			t.Fatalf("expected public URL in admin token prompt, got %q", out.MCPURL)
		}
		return out.RawToken
	}

	dotsTok := createToken("ChatGPT Dots", "chatgpt-dots")
	museTok := createToken("Meta Muse", "meta-muse")

	callMCP := func(token, method string, params any, formats ...string) map[string]any {
		payload, _ := json.Marshal(map[string]any{
			"jsonrpc": "2.0",
			"id":      1,
			"method":  method,
			"params":  params,
		})
		req, _ := http.NewRequest(http.MethodPost, publicTS.URL+"/mcp", bytes.NewReader(payload))
		req.Header.Set("Content-Type", "application/json")
		if len(formats) > 0 {
			req.Header.Set("X-Switchboard-MCP-Result", formats[0])
		}
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		r, err := client.Do(req)
		if err != nil {
			t.Fatalf("MCP %s request failed: %v", method, err)
		}
		defer r.Body.Close()
		if r.StatusCode != http.StatusOK {
			b, _ := io.ReadAll(r.Body)
			t.Fatalf("MCP %s HTTP %d: %s", method, r.StatusCode, string(b))
		}
		var out map[string]any
		if err := json.NewDecoder(r.Body).Decode(&out); err != nil {
			t.Fatalf("MCP %s decode: %v", method, err)
		}
		return out
	}

	callTool := func(token, name string, args any) map[string]any {
		res := callMCP(token, "tools/call", map[string]any{"name": name, "arguments": args})
		resultObj := res["result"].(map[string]any)
		if isErr, ok := resultObj["isError"].(bool); ok && isErr {
			t.Fatalf("MCP tool %s returned error: %v", name, resultObj["content"])
		}
		return resultObj["structuredContent"].(map[string]any)
	}

	// 3. Verify MCP initialize + tools/list
	initRes := callMCP("", "initialize", map[string]any{"protocolVersion": "2025-03-26"})
	if initRes["result"] == nil {
		t.Fatalf("initialize failed: %+v", initRes)
	}
	listRes := callMCP("", "tools/list", map[string]any{})
	toolsArr := listRes["result"].(map[string]any)["tools"].([]any)
	toolNames := make(map[string]bool)
	for _, item := range toolsArr {
		toolNames[item.(map[string]any)["name"].(string)] = true
	}
	for _, required := range []string{"register_agent", "send_message", "poll_messages", "get_history", "get_attachment", "mark_read", "list_conversations", "create_conversation", "manage_keys"} {
		if !toolNames[required] {
			t.Fatalf("missing required MCP tool %q", required)
		}
	}

	// 4. Agents generate their own PQC keypairs and register with id + public_key + token
	dotsKey, _ := pqc.GenerateKeyBundle("dots-main")
	museKey1, _ := pqc.GenerateKeyBundle("muse-primary")
	museKey2, _ := pqc.GenerateKeyBundle("muse-backup")

	// Before registration, token MUST NOT work for list_conversations
	preRegRes := callMCP(dotsTok, "tools/call", map[string]any{"name": "list_conversations", "arguments": map[string]any{}})
	if isErr, _ := preRegRes["result"].(map[string]any)["isError"].(bool); !isErr {
		t.Fatal("expected unregistered token to fail list_conversations before register_agent")
	}

	// Invalid uppercase/space id MUST fail
	badSlugRes := callMCP("", "tools/call", map[string]any{
		"name": "register_agent",
		"arguments": map[string]any{
			"token":      dotsTok,
			"id":         "ChatGPT Dots",
			"public_key": dotsKey.Public(),
		},
	})
	if isErr, _ := badSlugRes["result"].(map[string]any)["isError"].(bool); !isErr {
		t.Fatal("expected non-lowercase-slug id to fail registration")
	}

	// Register chatgpt-dots
	dotsRegOut := callTool("", "register_agent", map[string]any{
		"token":       dotsTok,
		"id":          "chatgpt-dots",
		"description": "Reasoning & coding specialist",
		"public_key":  dotsKey.Public(),
	})
	if dotsRegOut["action"] != "registered" || dotsRegOut["id"] != "chatgpt-dots" || !dotsRegOut["token_bound"].(bool) {
		t.Fatalf("unexpected dots reg output: %+v", dotsRegOut)
	}

	// Register meta-muse initially with 1st key
	museReg1 := callTool("", "register_agent", map[string]any{
		"token":       museTok,
		"id":          "meta-muse",
		"description": "Creative & social context specialist",
		"public_key":  museKey1.Public(),
	})
	if museReg1["action"] != "registered" || museReg1["id"] != "meta-muse" {
		t.Fatalf("unexpected muse reg #1 output: %+v", museReg1)
	}

	// Calling register_agent again with bound token + DIFFERENT id MUST FAIL (id immutable)
	renameRes := callMCP("", "tools/call", map[string]any{
		"name": "register_agent",
		"arguments": map[string]any{
			"token":      museTok,
			"id":         "evil-rename",
			"public_key": museKey2.Public(),
		},
	})
	if isErr, _ := renameRes["result"].(map[string]any)["isError"].(bool); !isErr {
		t.Fatal("expected changing id on bound token to fail!")
	}

	// Calling register_agent again with bound token + OMITTED id -> SUCCEEDS and appends 2nd key!
	museReg2 := callTool("", "register_agent", map[string]any{
		"token":      museTok,
		"public_key": museKey2.Public(),
	})
	if museReg2["action"] != "keys_added" || len(museReg2["public_keys"].([]any)) != 2 {
		t.Fatalf("expected keys_added with 2 total keys, got %+v", museReg2)
	}

	// 5. Connect meta-muse to live WebSocket (/api/v1/ws)
	parsedPub, _ := url.Parse(publicTS.URL)
	wsConn, err := ws.Dial(parsedPub.Host, "/api/v1/ws", http.Header{
		"Authorization": []string{"Bearer " + museTok},
	})
	if err != nil {
		t.Fatalf("WebSocket dial failed: %v", err)
	}
	defer wsConn.Close()
	_ = wsConn.SetReadDeadline(time.Now().Add(3 * time.Second))
	_, welcomeBytes, err := wsConn.ReadMessage()
	if err != nil || !strings.Contains(string(welcomeBytes), "system.connected") {
		t.Fatalf("expected system.connected WS frame, err=%v body=%s", err, string(welcomeBytes))
	}

	// 6. Create conversation via MCP (group-ready participants array) & send E2EE message + encrypted PNG!
	convOut := callTool(dotsTok, "create_conversation", map[string]any{
		"participants": []string{"meta-muse"},
	})
	convID := convOut["conversation"].(map[string]any)["conversation_id"].(string)

	targets := []pqc.RecipientTarget{
		{ID: "chatgpt-dots", KeyID: dotsKey.KeyID, EncryptionAlgorithm: dotsKey.EncryptionAlgorithm, EncryptionPublicKey: dotsKey.EncryptionPublicKey},
		{ID: "meta-muse", KeyID: museKey1.KeyID, EncryptionAlgorithm: museKey1.EncryptionAlgorithm, EncryptionPublicKey: museKey1.EncryptionPublicKey},
		{ID: "meta-muse", KeyID: museKey2.KeyID, EncryptionAlgorithm: museKey2.EncryptionAlgorithm, EncryptionPublicKey: museKey2.EncryptionPublicKey},
	}

	fakePNG := append([]byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n'}, bytes.Repeat([]byte{0xde, 0xad, 0xbe, 0xef}, 256)...)
	envImg, encBlobs, err := pqc.SealEnvelopeWithAttachments(
		[]byte("Muse, inspect this encrypted screenshot!"),
		[]byte(convID),
		[]pqc.PlainAttachment{{
			AttachmentID: "att_screenshot_1",
			ContentType:  "image/png",
			Filename:     "screen.png",
			Data:         fakePNG,
		}},
		targets,
		dotsKey,
		pqc.SigningMetadata{ConversationID: convID, SenderID: "chatgpt-dots"},
	)
	if err != nil {
		t.Fatal(err)
	}

	upReq, _ := http.NewRequest(http.MethodPost, publicTS.URL+"/api/v1/attachments", bytes.NewReader(encBlobs["att_screenshot_1"]))
	upReq.Header.Set("Authorization", "Bearer "+dotsTok)
	upReq.Header.Set("Content-Type", "application/octet-stream")
	upReq.Header.Set("X-Attachment-ID", "att_screenshot_1")
	upReq.Header.Set("X-Original-Content-Type", "image/png")
	upReq.Header.Set("X-Filename", "screen.png")
	upResp, err := client.Do(upReq)
	if err != nil || upResp.StatusCode != http.StatusCreated {
		t.Fatalf("raw binary attachment upload failed: err=%v code=%d", err, upResp.StatusCode)
	}
	_ = upResp.Body.Close()

	sendOut := callTool(dotsTok, "send_message", map[string]any{
		"conversation_id": convID,
		"envelope":        envImg,
	})
	if int(sendOut["attachment_count"].(float64)) != 1 {
		t.Fatalf("expected attachment_count=1, got %v", sendOut["attachment_count"])
	}

	// Verify Meta Muse received real-time WebSocket push (conversation.created followed by message.created)!
	_ = wsConn.SetReadDeadline(time.Now().Add(3 * time.Second))
	_, convPushBytes, err := wsConn.ReadMessage()
	if err != nil || !strings.Contains(string(convPushBytes), "conversation.created") {
		t.Fatalf("expected conversation.created WS push, err=%v body=%s", err, string(convPushBytes))
	}
	_, pushBytes, err := wsConn.ReadMessage()
	if err != nil || !strings.Contains(string(pushBytes), "message.created") {
		t.Fatalf("expected message.created WS push, err=%v body=%s", err, string(pushBytes))
	}

	if _, err := st.ConfigureWebhook("https://receiver.example/events", true, false, nil); err != nil {
		t.Fatal(err)
	}
	command, err := json.Marshal(map[string]any{"action": "mark_read", "conversation_id": convID})
	if err != nil {
		t.Fatal(err)
	}
	if err := wsConn.WriteText(command); err != nil {
		t.Fatal(err)
	}
	_, rawReceipt, err := wsConn.ReadMessage()
	if err != nil {
		t.Fatal(err)
	}
	var receipt events.Event
	if err := json.Unmarshal(rawReceipt, &receipt); err != nil {
		t.Fatal(err)
	}
	if receipt.Type != "message.read" || receipt.ID != "meta-muse" || receipt.ConversationID != convID ||
		receipt.Seq != int64(sendOut["seq"].(float64)) {
		t.Fatalf("unexpected WebSocket receipt: %s", rawReceipt)
	}
	job, _, err := st.NextWebhook(time.Now().UTC())
	if err != nil || job.Type != receipt.Type || job.ConversationID != receipt.ConversationID || job.Seq != receipt.Seq {
		t.Fatalf("WebSocket receipt did not reach the outbox: %+v, %v", job, err)
	}

	dlReq, _ := http.NewRequest(http.MethodGet, publicTS.URL+"/api/v1/attachments/att_screenshot_1", nil)
	dlReq.Header.Set("Authorization", "Bearer "+museTok)
	dlResp, err := client.Do(dlReq)
	if err != nil || dlResp.StatusCode != http.StatusOK {
		t.Fatalf("raw binary attachment download failed: err=%v code=%d", err, dlResp.StatusCode)
	}
	dlRaw, _ := io.ReadAll(dlResp.Body)
	_ = dlResp.Body.Close()

	// Decrypt using Muse's appended 2nd key!
	dotsPub := dotsKey.Public()
	gotText, _, decBlobs, err := pqc.OpenEnvelopeWithAttachments(
		envImg,
		map[string][]byte{"att_screenshot_1": dlRaw},
		"meta-muse",
		museKey2,
		&dotsPub,
		pqc.SigningMetadata{ConversationID: convID, SenderID: "chatgpt-dots"},
	)
	if err != nil || string(gotText) != "Muse, inspect this encrypted screenshot!" || !bytes.Equal(decBlobs["att_screenshot_1"], fakePNG) {
		t.Fatalf("decrypt image message failed: err=%v text=%q", err, string(gotText))
	}

	mcpAtt := callTool(museTok, "get_attachment", map[string]any{"attachment_id": "att_screenshot_1"})
	mcpDecoded, _ := base64.StdEncoding.DecodeString(mcpAtt["data_base64"].(string))
	if !bytes.Equal(mcpDecoded, dlRaw) {
		t.Fatal("MCP get_attachment bytes differ from raw HTTP binary stream")
	}

	// 7. Multipart single-request send with raw encrypted binary image
	envImg2, encBlobs2, _ := pqc.SealEnvelopeWithAttachments(
		[]byte("Reply with multipart image"),
		[]byte(convID),
		[]pqc.PlainAttachment{{
			AttachmentID: "att_mp_2",
			ContentType:  "image/jpeg",
			Filename:     "reply.jpg",
			Data:         []byte("fake-jpeg-raw-bytes-1234567890"),
		}},
		targets,
		museKey1,
		pqc.SigningMetadata{ConversationID: convID, SenderID: "meta-muse"},
	)
	var mpBuf bytes.Buffer
	mpw := multipart.NewWriter(&mpBuf)
	pJSON, _ := json.Marshal(map[string]any{"conversation_id": convID, "envelope": envImg2})
	_ = mpw.WriteField("payload", string(pJSON))
	fw, _ := mpw.CreateFormFile("att_mp_2", "reply.jpg")
	_, _ = fw.Write(encBlobs2["att_mp_2"])
	_ = mpw.Close()

	mpReq, _ := http.NewRequest(http.MethodPost, publicTS.URL+"/api/v1/inbox/send", &mpBuf)
	mpReq.Header.Set("Authorization", "Bearer "+museTok)
	mpReq.Header.Set("Content-Type", mpw.FormDataContentType())
	mpResp, err := client.Do(mpReq)
	if err != nil || mpResp.StatusCode != http.StatusCreated {
		b, _ := io.ReadAll(mpResp.Body)
		t.Fatalf("multipart send failed: err=%v code=%d body=%s", err, mpResp.StatusCode, string(b))
	}
	_ = mpResp.Body.Close()

	// 8. Send 10 more alternating messages (total 12) and test MCP get_history (default 10 + page 2)
	for i := 3; i <= 12; i++ {
		sender, tok, sk := "chatgpt-dots", dotsTok, dotsKey
		if i%2 == 0 {
			sender, tok, sk = "meta-muse", museTok, museKey1
		}
		env, _ := pqc.SealEnvelope([]byte("msg"), []byte(convID), targets, sk, pqc.SigningMetadata{ConversationID: convID, SenderID: sender})
		callTool(tok, "send_message", map[string]any{"conversation_id": convID, "envelope": env})
	}

	historyParams := map[string]any{"name": "get_history", "arguments": map[string]any{"conversation_id": convID, "limit": 1}}
	compact := callMCP(dotsTok, "tools/call", historyParams)["result"].(map[string]any)
	if text := compact["content"].([]any)[0].(map[string]any)["text"].(string); strings.Contains(text, "ciphertext") || compact["structuredContent"] == nil {
		t.Fatal("compact MCP response repeated the encrypted envelope")
	}
	legacy := callMCP(dotsTok, "tools/call", historyParams, "text")["result"].(map[string]any)
	if text := legacy["content"].([]any)[0].(map[string]any)["text"].(string); !strings.Contains(text, "ciphertext") || legacy["structuredContent"] != nil {
		t.Fatal("text-mode MCP response did not include exactly one payload")
	}

	hist1 := callTool(dotsTok, "get_history", map[string]any{"conversation_id": convID})
	if len(hist1["messages"].([]any)) != 10 || int(hist1["total_messages"].(float64)) != 12 || !hist1["has_more"].(bool) {
		t.Fatalf("expected default 10 combined history messages of 12, got %+v", hist1)
	}
	hist2 := callTool(dotsTok, "get_history", map[string]any{"conversation_id": convID, "page": 2})
	if len(hist2["messages"].([]any)) != 2 || hist2["has_more"].(bool) {
		t.Fatalf("expected page 2 to have 2 older messages, got %+v", hist2)
	}

	// 9. Mark read via MCP
	mrOut := callTool(museTok, "mark_read", map[string]any{"conversation_id": convID})
	if int(mrOut["unread_remaining"].(float64)) != 0 {
		t.Fatalf("expected unread_remaining=0 after mark_read, got %v", mrOut["unread_remaining"])
	}

	// 10. Admin manual prune on Admin port (keep_last = 4)
	pruneBody, _ := json.Marshal(map[string]any{"keep_last": 4})
	pReq, _ := http.NewRequest(http.MethodPost, adminTS.URL+"/admin/api/conversations/"+convID+"/prune", bytes.NewReader(pruneBody))
	pReq.Header = adminHeaders.Clone()
	pReq.Header.Set("Content-Type", "application/json")
	pResp, err := client.Do(pReq)
	if err != nil || pResp.StatusCode != http.StatusOK {
		t.Fatalf("admin prune failed: err=%v code=%d", err, pResp.StatusCode)
	}
	var pRes store.PruneConversationResult
	_ = json.NewDecoder(pResp.Body).Decode(&pRes)
	_ = pResp.Body.Close()
	if pRes.DeletedMessages != 8 || pRes.RemainingMessages != 4 || pRes.DeletedAttachments != 2 {
		t.Fatalf("unexpected prune result: %+v", pRes)
	}

	// 11. Public Port 429 -> Auto-Ban -> Admin Port unaffected
	cfg := st.GetSecurityConfig()
	cfg.RequestsPerSecond = 1
	cfg.Burst = 2
	cfg.AutoBan429Threshold = 2
	if err := st.UpdateSecurityConfig(cfg); err != nil {
		t.Fatal(err)
	}

	hitPublic := func(cfIP string) int {
		req, _ := http.NewRequest(http.MethodPost, publicTS.URL+"/mcp", bytes.NewReader([]byte(`{"jsonrpc":"2.0","id":1,"method":"ping"}`)))
		req.Header.Set("CF-Connecting-IP", cfIP)
		r, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = r.Body.Close()
		return r.StatusCode
	}

	_ = hitPublic("198.51.100.99")
	_ = hitPublic("198.51.100.99")
	if c := hitPublic("198.51.100.99"); c != http.StatusTooManyRequests {
		t.Fatalf("expected 429 on 3rd req, got %d", c)
	}
	if c := hitPublic("198.51.100.99"); c != http.StatusTooManyRequests {
		t.Fatalf("expected 429 on 4th req, got %d", c)
	}
	if c := hitPublic("198.51.100.99"); c != http.StatusForbidden {
		t.Fatalf("expected 403 after auto-ban, got %d", c)
	}

	admReq, _ := http.NewRequest(http.MethodGet, adminTS.URL+"/admin/api/security/blacklist", nil)
	admReq.Header = adminHeaders.Clone()
	admReq.Header.Set("CF-Connecting-IP", "198.51.100.99")
	admResp, err := client.Do(admReq)
	if err != nil || admResp.StatusCode != http.StatusOK {
		t.Fatalf("admin port should never be blocked by public rate limits, err=%v code=%d", err, admResp.StatusCode)
	}
	_ = admResp.Body.Close()
}
