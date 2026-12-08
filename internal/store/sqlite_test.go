package store

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/shxxyz/agent-switchboard/internal/pqc"
)

func TestStore_SQLiteHistory(t *testing.T) {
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
	// 3 KiB of payload per message to exercise separate message and metadata storage.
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

	var rowCount, metadataBytes int
	if err := s.db.QueryRow("SELECT count(*) FROM messages").Scan(&rowCount); err != nil {
		t.Fatal(err)
	}
	if err := s.db.QueryRow("SELECT sum(length(body)) FROM records").Scan(&metadataBytes); err != nil {
		t.Fatal(err)
	}
	if rowCount != n || metadataBytes > 512*1024 {
		t.Fatalf("message rows=%d, metadata bytes=%d", rowCount, metadataBytes)
	}
	for _, name := range []string{stateFileName, logDirName} {
		if _, err := os.Stat(filepath.Join(dir, name)); !os.IsNotExist(err) {
			t.Fatalf("legacy file or directory %s was created: %v", name, err)
		}
	}
	// Simulate a database produced by the previous SQLite release.
	old := s.state
	old.SchemaVersion = 4
	rawOld, err := json.Marshal(old)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec(`CREATE TABLE metadata(singleton INTEGER PRIMARY KEY,state BLOB NOT NULL)`); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec("INSERT INTO metadata VALUES(1,?)", rawOld); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec("DROP TABLE records; DROP TABLE message_replays"); err != nil {
		t.Fatal(err)
	}

	if err := s.Close(); err != nil {
		t.Fatal(err)
	}

	s2, err := Open(dir)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	t.Cleanup(func() { _ = s2.Close() })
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
	first, err := s2.readMessage(1)
	if err != nil {
		t.Fatal(err)
	}
	resend := SendMessageInput{SenderID: first.SenderID, ConversationID: first.ConversationID, Envelope: first.Envelope}
	if _, _, err := s2.SendMessage(resend); !errors.Is(err, ErrMessageReplay) {
		t.Fatalf("replay after upgrade: %v", err)
	}

	// Failing the metadata write must also roll back the deleted message rows.
	keep := 10
	if _, err := s2.db.Exec(`CREATE TEMP TRIGGER fail_metadata BEFORE UPDATE ON records WHEN NEW.kind = 'conversation'
		BEGIN SELECT RAISE(ABORT, 'simulated metadata write failure'); END`); err != nil {
		t.Fatal(err)
	}
	if _, err := s2.PruneConversation(conv.ID, PruneConversationInput{KeepLast: &keep}); err == nil {
		t.Fatal("prune succeeded despite metadata write failure")
	}
	afterFailure, err := s2.GetHistory(GetHistoryInput{ID: "chatgpt-dots", ConversationID: conv.ID})
	if err != nil || afterFailure.TotalMessages != n {
		t.Fatalf("failed prune changed history: %+v, err=%v", afterFailure, err)
	}
	if _, err := s2.db.Exec("DROP TRIGGER fail_metadata"); err != nil {
		t.Fatal(err)
	}
	res, err := s2.PruneConversation(conv.ID, PruneConversationInput{KeepLast: &keep})
	if err != nil {
		t.Fatal(err)
	}
	if res.DeletedMessages != n-10 || res.RemainingMessages != 10 {
		t.Fatalf("unexpected prune result: %+v", res)
	}
	if err := s2.db.QueryRow("SELECT count(*) FROM messages").Scan(&rowCount); err != nil {
		t.Fatal(err)
	}
	if rowCount != keep || s2.Stats().CurrentSeq != n {
		t.Fatalf("after prune: message rows=%d, global seq=%d", rowCount, s2.Stats().CurrentSeq)
	}
	if _, _, err := s2.SendMessage(resend); !errors.Is(err, ErrMessageReplay) {
		t.Fatalf("replay after prune: %v", err)
	}

}

func TestStore_MigratesLegacyHistory(t *testing.T) {
	for _, format := range []string{"inline", "jsonl"} {
		t.Run(format, func(t *testing.T) { testLegacyHistory(t, format) })
	}
}

func testLegacyHistory(t *testing.T, format string) {
	t.Helper()
	dir := t.TempDir()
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
	if format == "jsonl" {
		legacy["schema_version"] = 3
		legacy["next_seq"] = 1 // The last log record was fsynced before metadata.
		messages := legacy["messages"].([]any)
		delete(legacy, "messages")
		path := filepath.Join(dir, logDirName)
		if err := os.Mkdir(path, 0o700); err != nil {
			t.Fatal(err)
		}
		var log []byte
		for _, msg := range messages {
			raw, err := json.Marshal(msg)
			if err != nil {
				t.Fatal(err)
			}
			log = append(append(log, raw...), '\n')
		}
		log = append(log, `{"incomplete":`...)
		if err := os.WriteFile(filepath.Join(path, convID+".jsonl"), log, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	raw, _ := json.Marshal(legacy)
	if err := os.WriteFile(filepath.Join(dir, stateFileName), raw, 0o600); err != nil {
		t.Fatal(err)
	}

	s, err := Open(dir)
	if err != nil {
		t.Fatalf("open legacy state: %v", err)
	}
	t.Cleanup(func() { _ = s.Close() })
	if original, err := os.ReadFile(filepath.Join(dir, stateFileName)); err != nil || string(original) != string(raw) {
		t.Fatalf("original state changed: %v", err)
	}
	if s.Stats().CurrentSeq != 2 {
		t.Fatal("global sequence was not recovered")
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
	if _, err := s.PruneConversation(convID, PruneConversationInput{ClearAll: true}); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	if stats := reopened.Stats(); stats.MessagesTotal != 0 || stats.CurrentSeq != 2 {
		t.Fatalf("legacy import ran again: %+v", stats)
	}
}
