package bot

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/shxxyz/agent-switchboard/internal/api"
	"github.com/shxxyz/agent-switchboard/internal/protocol"
	"github.com/shxxyz/agent-switchboard/internal/security"
	"github.com/shxxyz/agent-switchboard/internal/store"
)

func TestBotCLI(t *testing.T) {
	dir := t.TempDir()
	st, err := store.Open(filepath.Join(dir, "server"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	cfg := st.GetSecurityConfig()
	cfg.RateLimitEnabled = false
	if err := st.UpdateSecurityConfig(cfg); err != nil {
		t.Fatal(err)
	}
	admin, _, err := security.NewAdminAuth(st, "test-admin")
	if err != nil {
		t.Fatal(err)
	}
	handler := api.NewServer(st, admin, api.ServerOptions{DisableMCP: true}).PublicHandler()
	var dropReceipt atomic.Bool
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v1/inbox/send" && dropReceipt.Swap(false) {
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, r)
			if response.Code == http.StatusCreated {
				// Simulate a transport failure after Switchboard committed the send.
				w.WriteHeader(http.StatusBadGateway)
			} else {
				w.WriteHeader(response.Code)
			}
			return
		}
		handler.ServeHTTP(w, r)
	}))
	defer server.Close()
	response, err := server.Client().Get(server.URL + "/mcp")
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusNotFound {
		t.Fatal("MCP is reachable in CLI-only mode")
	}
	newBot := func(id string) string {
		t.Helper()
		_, token, err := st.CreateRegistrationToken(id, id, 3600)
		if err != nil {
			t.Fatal(err)
		}
		profile := filepath.Join(dir, id+".sqlite3")
		t.Setenv("SWITCHBOARD_BOT_TOKEN", token)
		runBot(t, profile, "init", "--id", id, "--url", server.URL)
		t.Setenv("SWITCHBOARD_BOT_TOKEN", "")
		return profile
	}

	alice, bob := newBot("alice"), newBot("bob")
	attachment := filepath.Join(dir, "test.txt")
	if err := os.WriteFile(attachment, []byte("attachment content"), 0o600); err != nil {
		t.Fatal(err)
	}
	var sent, retried sendReceipt
	dropReceipt.Store(true)
	var output bytes.Buffer
	err = Run([]string{"send", "--profile", alice, "--to", "bob,bob,alice", "--message", "hello bob", "--request-id", "one", "--attach", attachment}, strings.NewReader(""), &output, &output)
	var failed sendReceipt
	decodeBot(t, output.Bytes(), &failed)
	if err == nil || !strings.Contains(failed.Error, "502") || st.Stats().MessagesTotal != 1 {
		t.Fatalf("transport failure did not leave one committed message: %+v, %v", failed, err)
	}
	decodeBot(t, runBot(t, alice, "retry", "--request-id", "one"), &sent)
	decodeBot(t, runBot(t, alice, "retry", "--request-id", "one"), &retried)
	if sent.MessageID == "" || sent.MessageID != retried.MessageID || retried.RequestID != "one" {
		t.Fatalf("invalid retry receipt: %+v / %+v", sent, retried)
	}
	// Sender keys remain available for past messages after account deletion.
	if err := st.DeleteAgent("alice"); err != nil {
		t.Fatal(err)
	}
	var inbox openedInbox
	outputDir := filepath.Join(dir, "downloads")
	decodeBot(t, runBot(t, bob, "poll", "--attachments-dir", outputDir), &inbox)
	if len(inbox.Messages) != 1 || inbox.Messages[0].Text != "hello bob" || inbox.Messages[0].ID != sent.MessageID || inbox.NextSeq != sent.Seq {
		t.Fatalf("unexpected inbox: %+v", inbox)
	}
	data, err := os.ReadFile(inbox.Messages[0].Attachments[0].Path)
	if err != nil || string(data) != "attachment content" {
		t.Fatalf("downloaded attachment: %q (%v)", data, err)
	}
	// Polling alone does not acknowledge delivery, and attachment replay is safe.
	decodeBot(t, runBot(t, bob, "poll", "--attachments-dir", outputDir), &inbox)
	if len(inbox.Messages) != 1 {
		t.Fatal("poll advanced the local cursor without acknowledgement")
	}
	runBot(t, bob, "read", "--to", "alice", "--through", "1")
	runBot(t, bob, "ack", "--through", "1")
	decodeBot(t, runBot(t, bob, "poll"), &inbox)
	if len(inbox.Messages) != 0 || inbox.NextSeq != 1 {
		t.Fatalf("ack did not persist across CLI calls: %+v", inbox)
	}

	charlie, dave, elise := newBot("charlie"), newBot("dave"), newBot("elise")
	var directory struct {
		Users []protocol.DirectoryUser `json:"users"`
	}
	decodeBot(t, runBot(t, bob, "users"), &directory)
	if len(directory.Users) != 3 || directory.Users[0].ID != "charlie" ||
		directory.Users[1].ID != "dave" || directory.Users[2].ID != "elise" {
		t.Fatalf("unexpected directory: %+v", directory)
	}
	output.Reset()
	dropReceipt.Store(true)
	err = Run([]string{"send", "--profile", bob, "--to", "charlie,dave|elise|dave,charlie", "--request-id", "fanout", "--message", "two conversations"},
		strings.NewReader(""), &output, &output)
	if err == nil || st.Stats().MessagesTotal != 3 {
		t.Fatalf("expected both conversations to commit despite the first response failing: %v", err)
	}
	var partial, batch batchReceipt
	decodeBot(t, output.Bytes(), &partial)
	if len(partial.Deliveries) != 2 || partial.Deliveries[0].Error == "" || partial.Deliveries[1].MessageID == "" {
		t.Fatalf("missing partial delivery information: %+v", partial)
	}
	decodeBot(t, runBot(t, bob, "retry", "--request-id", "fanout"), &batch)
	if len(batch.Deliveries) != 2 || batch.Deliveries[0].MessageID == "" || batch.Deliveries[1].MessageID != partial.Deliveries[1].MessageID ||
		st.Stats().MessagesTotal != 3 {
		t.Fatalf("unexpected retry: %+v", batch)
	}
	for _, peer := range []struct {
		profile string
		to      string
	}{{charlie, "bob,dave"}, {dave, "bob,charlie"}, {elise, "bob"}} {
		var messages openedInbox
		decodeBot(t, runBot(t, peer.profile, "poll"), &messages)
		if len(messages.Messages) != 1 || strings.Join(messages.Messages[0].To, ",") != peer.to ||
			messages.Messages[0].Text != "two conversations" {
			t.Fatalf("incorrect conversation fanout for %s: %+v", peer.to, messages)
		}
	}
}

func runBot(t *testing.T, profile, command string, args ...string) []byte {
	t.Helper()
	var stdout, stderr bytes.Buffer
	args = append([]string{command, "--profile", profile}, args...)
	if err := Run(args, strings.NewReader(""), &stdout, &stderr); err != nil {
		t.Fatalf("bot %s: %v (%s)", command, err, stderr.String())
	}
	return stdout.Bytes()
}

func decodeBot(t *testing.T, raw []byte, dst any) {
	t.Helper()
	if err := json.Unmarshal(raw, dst); err != nil {
		t.Fatal(err)
	}
}
