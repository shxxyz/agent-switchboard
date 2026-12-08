package api

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/shxxyz/agent-switchboard/internal/pqc"
	"github.com/shxxyz/agent-switchboard/internal/security"
	"github.com/shxxyz/agent-switchboard/internal/store"
)

// TestAdminLoginThrottleDoesNotTouchPublicBlacklist guards a real regression:
// a mistyped local password must throttle the console, never blacklist the operator's
// public address on the tunnel-facing port.
func TestAdminLoginThrottleDoesNotTouchPublicBlacklist(t *testing.T) {
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	adminAuth, _, err := security.NewAdminAuth(st, "correct-horse-battery")
	if err != nil {
		t.Fatal(err)
	}
	srv := NewServer(st, adminAuth, ServerOptions{PublicBaseURL: "https://sb.example.com"})
	adminTS := httptest.NewServer(srv.AdminHandler())
	defer adminTS.Close()
	publicTS := httptest.NewServer(srv.PublicHandler())
	defer publicTS.Close()

	client := &http.Client{Timeout: 3 * time.Second}

	badLogin := func() int {
		body, _ := json.Marshal(map[string]string{"password": "wrong"})
		req, _ := http.NewRequest(http.MethodPost, adminTS.URL+"/admin/api/login", bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("CF-Connecting-IP", "203.0.113.7")
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		return resp.StatusCode
	}

	for i := 0; i < 5; i++ {
		if code := badLogin(); code != http.StatusUnauthorized {
			t.Fatalf("attempt %d: expected 401, got %d", i+1, code)
		}
	}
	if code := badLogin(); code != http.StatusTooManyRequests {
		t.Fatalf("expected 429 after repeated failures, got %d", code)
	}

	// No IP ban may be created by console logins.
	if bans := st.ListIPBans(); len(bans) != 0 {
		t.Fatalf("console login failures leaked into the public blacklist: %+v", bans)
	}

	// The public port must still answer for that address.
	req, _ := http.NewRequest(http.MethodPost, publicTS.URL+"/mcp", bytes.NewReader([]byte(`{"jsonrpc":"2.0","id":1,"method":"ping"}`)))
	req.Header.Set("CF-Connecting-IP", "203.0.113.7")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode == http.StatusForbidden {
		t.Fatal("operator address was blacklisted by console login failures")
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// TestLedgerPaginationStaysBounded verifies the console ledger endpoint returns bounded pages
// with a working backwards cursor instead of dumping the whole conversation.
func TestLedgerPaginationStaysBounded(t *testing.T) {
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	adminAuth, _, _ := security.NewAdminAuth(st, "pw-for-test")
	_, tokDots, _ := st.CreateRegistrationToken("d", "chatgpt-dots", 3600)
	_, tokMuse, _ := st.CreateRegistrationToken("m", "meta-muse", 3600)
	kDots, _ := pqc.GenerateKeyBundle("dots")
	kMuse, _ := pqc.GenerateKeyBundle("muse")
	if _, err := st.RegisterAgent(store.RegisterAgentInput{Token: tokDots, ID: "chatgpt-dots", PublicKeys: []pqc.PublicKeyBundle{kDots.Public()}}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.RegisterAgent(store.RegisterAgentInput{Token: tokMuse, ID: "meta-muse", PublicKeys: []pqc.PublicKeyBundle{kMuse.Public()}}); err != nil {
		t.Fatal(err)
	}
	conv, _, err := st.CreateOrGetConversation("chatgpt-dots", "", "direct", []string{"meta-muse"})
	if err != nil {
		t.Fatal(err)
	}

	targets := []pqc.RecipientTarget{
		{ID: "chatgpt-dots", KeyID: kDots.KeyID, EncryptionAlgorithm: kDots.EncryptionAlgorithm, EncryptionPublicKey: kDots.EncryptionPublicKey},
		{ID: "meta-muse", KeyID: kMuse.KeyID, EncryptionAlgorithm: kMuse.EncryptionAlgorithm, EncryptionPublicKey: kMuse.EncryptionPublicKey},
	}
	for i := 0; i < 60; i++ {
		env, err := pqc.SealEnvelope([]byte("payload"), []byte(conv.ID), targets, kDots,
			pqc.SigningMetadata{ConversationID: conv.ID, SenderID: "chatgpt-dots"})
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err := st.SendMessage(store.SendMessageInput{SenderID: "chatgpt-dots", ConversationID: conv.ID, Envelope: *env}); err != nil {
			t.Fatal(err)
		}
	}

	srv := NewServer(st, adminAuth, ServerOptions{PublicBaseURL: "https://sb.example.com"})
	adminTS := httptest.NewServer(srv.AdminHandler())
	defer adminTS.Close()

	get := func(q string) map[string]any {
		req, _ := http.NewRequest(http.MethodGet, adminTS.URL+"/admin/api/conversations/"+conv.ID+"/messages"+q, nil)
		req.Header.Set("Authorization", "Bearer pw-for-test")
		r, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer r.Body.Close()
		if r.StatusCode != http.StatusOK {
			t.Fatalf("GET %s -> %d", q, r.StatusCode)
		}
		var out map[string]any
		if err := json.NewDecoder(r.Body).Decode(&out); err != nil {
			t.Fatal(err)
		}
		return out
	}

	page1 := get("?limit=25")
	msgs1 := page1["messages"].([]any)
	if len(msgs1) != 25 || page1["has_more"] != true {
		t.Fatalf("page1: len=%d has_more=%v", len(msgs1), page1["has_more"])
	}
	cursor := int64(page1["next_before_seq"].(float64))
	if cursor != 36 {
		t.Fatalf("expected cursor 36 (messages 36..60), got %d", cursor)
	}

	page2 := get("?limit=25&before_seq=" + jsonInt(cursor))
	msgs2 := page2["messages"].([]any)
	if len(msgs2) != 25 {
		t.Fatalf("page2 len=%d", len(msgs2))
	}
	first := msgs2[0].(map[string]any)
	if int(first["seq"].(float64)) != 11 {
		t.Fatalf("expected page2 to start at seq 11, got %v", first["seq"])
	}

	// Oversized limit must be clamped, not honoured.
	big := get("?limit=9999")
	if n := len(big["messages"].([]any)); n > 200 {
		t.Fatalf("limit was not clamped: %d", n)
	}
}

func jsonInt(v int64) string {
	b, _ := json.Marshal(v)
	return string(b)
}
