package store

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/shxxyz/agent-switchboard/internal/pqc"
)

// TestStore_AppendOnlyLog proves the message log is append-only and that the metadata
// document stays small no matter how much message history a conversation holds.
func TestStore_AppendOnlyLog(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	_, tokDots, _ := s.CreateRegistrationToken("d", "chatgpt-dots", 3600)
	_, tokMuse, _ := s.CreateRegistrationToken("m", "meta-muse", 3600)
	kDots, _ := pqc.GenerateKeyBundle("dots")
	kMuse, _ := pqc.GenerateKeyBundle("muse")
	if _, err := s.RegisterAgent(RegisterAgentInput{Token: tokDots, ID: "chatgpt-dots", PublicKeys: []pqc.PublicKeyBundle{kDots.Public()}}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.RegisterAgent(RegisterAgentInput{Token: tokMuse, ID: "meta-muse", PublicKeys: []pqc.PublicKeyBundle{kMuse.Public()}}); err != nil {
		t.Fatal(err)
	}
	conv, _, err := s.CreateOrGetConversation("chatgpt-dots", "", "direct", []string{"meta-muse"})
	if err != nil {
		t.Fatal(err)
	}

	targets := []pqc.RecipientTarget{
		{ID: "chatgpt-dots", KeyID: kDots.KeyID, EncryptionAlgorithm: kDots.EncryptionAlgorithm, EncryptionPublicKey: kDots.EncryptionPublicKey},
		{ID: "meta-muse", KeyID: kMuse.KeyID, EncryptionAlgorithm: kMuse.EncryptionAlgorithm, EncryptionPublicKey: kMuse.EncryptionPublicKey},
	}

	const n = 400
	// 3 KiB of payload per message so the log grows meaningfully.
	body := make([]byte, 3<<10)
	for i := 0; i < n; i++ {
		env, err := pqc.SealEnvelope(body, []byte(conv.ID), targets, kDots,
			pqc.SigningMetadata{ConversationID: conv.ID, SenderID: "chatgpt-dots"})
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err := s.SendMessage(SendMessageInput{
			SenderID:       "chatgpt-dots",
			ConversationID: conv.ID,
			Envelope:       *env,
		}); err != nil {
			t.Fatalf("send %d: %v", i, err)
		}
	}

	logPath := filepath.Join(dir, logDirName, conv.ID+".jsonl")
	logInfo, err := os.Stat(logPath)
	if err != nil {
		t.Fatalf("log file missing: %v", err)
	}
	stateInfo, err := os.Stat(filepath.Join(dir, stateFileName))
	if err != nil {
		t.Fatal(err)
	}

	// The message body must dominate storage, and metadata must stay tiny.
	if logInfo.Size() < int64(n)*(3<<10)/2 {
		t.Fatalf("log file suspiciously small: %d bytes", logInfo.Size())
	}
	if stateInfo.Size() > 512*1024 {
		t.Fatalf("state.json grew with message history: %d bytes (expected metadata-only)", stateInfo.Size())
	}

	// state.json must not contain message bodies at all.
	raw, err := os.ReadFile(filepath.Join(dir, stateFileName))
	if err != nil {
		t.Fatal(err)
	}
	var probe map[string]json.RawMessage
	if err := json.Unmarshal(raw, &probe); err != nil {
		t.Fatal(err)
	}
	if _, has := probe["messages"]; has {
		t.Fatal("state.json still embeds a messages array; per-message state rewrite was not removed")
	}

	// Reindexing on reopen must recover exactly the same history.
	s2, err := Open(dir)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	got, err := s2.GetHistory(GetHistoryInput{ID: "chatgpt-dots", ConversationID: conv.ID, Limit: 50})
	if err != nil {
		t.Fatal(err)
	}
	if got.TotalMessages != n || len(got.Messages) != 50 {
		t.Fatalf("history after reopen: total=%d page=%d", got.TotalMessages, len(got.Messages))
	}
	if got.Messages[len(got.Messages)-1].Seq != n {
		t.Fatalf("expected newest seq %d, got %d", n, got.Messages[len(got.Messages)-1].Seq)
	}

	// Pruning must rewrite the log and shrink it.
	keep := 10
	res, err := s2.PruneConversation(conv.ID, PruneConversationInput{KeepLast: &keep})
	if err != nil {
		t.Fatal(err)
	}
	if res.DeletedMessages != n-10 || res.RemainingMessages != 10 {
		t.Fatalf("unexpected prune result: %+v", res)
	}
	after, err := os.Stat(logPath)
	if err != nil {
		t.Fatal(err)
	}
	if after.Size() >= logInfo.Size()/2 {
		t.Fatalf("log did not shrink after prune: %d -> %d", logInfo.Size(), after.Size())
	}
}

// TestStore_MigratesLegacyInlineMessages ensures schema<=2 state.json files are upgraded in place.
func TestStore_MigratesLegacyInlineMessages(t *testing.T) {
	dir := t.TempDir()
	kDots, _ := pqc.GenerateKeyBundle("dots")
	kMuse, _ := pqc.GenerateKeyBundle("muse")

	convID := "conv_legacy01"
	legacy := map[string]any{
		"schema_version": 2,
		"next_seq":       2,
		"security_config": map[string]any{
			"rate_limit_enabled": true, "requests_per_second": 10, "burst": 20,
			"auto_ban_429_threshold": 20, "auto_ban_window_seconds": 60,
			"auto_ban_duration_seconds": 3600, "auth_fail_ban_threshold": 15,
			"mcp_auth_mode": "token_in_header_or_tool",
		},
		"agents": map[string]any{
			"chatgpt-dots": map[string]any{"id": "chatgpt-dots", "public_keys": []any{}, "created_at": "2026-01-01T00:00:00Z"},
			"meta-muse":    map[string]any{"id": "meta-muse", "public_keys": []any{}, "created_at": "2026-01-01T00:00:00Z"},
		},
		"conversations": map[string]any{
			convID: map[string]any{
				"conversation_id": convID, "type": "direct", "title": "legacy",
				"participants": []string{"chatgpt-dots", "meta-muse"},
				"read_cursors": map[string]int64{},
			},
		},
		"messages": []any{
			map[string]any{
				"message_id": "msg_a", "seq": 1, "conversation_id": convID,
				"sender_id": "chatgpt-dots", "created_at": "2026-01-01T00:00:00Z",
				"envelope": map[string]any{"version": pqc.EnvelopeVersion, "cipher": pqc.CipherAES256GCM},
			},
			map[string]any{
				"message_id": "msg_b", "seq": 2, "conversation_id": convID,
				"sender_id": "meta-muse", "created_at": "2026-01-01T00:01:00Z",
				"envelope": map[string]any{"version": pqc.EnvelopeVersion, "cipher": pqc.CipherAES256GCM},
			},
		},
	}
	raw, _ := json.Marshal(legacy)
	if err := os.WriteFile(filepath.Join(dir, stateFileName), raw, 0o600); err != nil {
		t.Fatal(err)
	}

	s, err := Open(dir)
	if err != nil {
		t.Fatalf("open legacy state: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, logDirName, convID+".jsonl")); err != nil {
		t.Fatalf("expected migrated jsonl log: %v", err)
	}
	hist, err := s.GetHistory(GetHistoryInput{ID: "chatgpt-dots", ConversationID: convID})
	if err != nil {
		t.Fatal(err)
	}
	if hist.TotalMessages != 2 || hist.Messages[0].ID != "msg_a" || hist.Messages[1].ID != "msg_b" {
		t.Fatalf("migrated history wrong: %+v", hist.Messages)
	}
	conv, _ := s.GetConversation(convID)
	if conv.MessageCount != 2 || conv.StorageBytes <= 0 || conv.LastMessageSeq != 2 {
		t.Fatalf("migrated counters wrong: %+v", conv)
	}
	_ = kDots
	_ = kMuse
}
