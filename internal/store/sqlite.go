package store

import (
	"bufio"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"

	"github.com/shxxyz/agent-switchboard/internal/model"
	"github.com/shxxyz/agent-switchboard/internal/pqc"
	_ "modernc.org/sqlite"
)

const databaseFileName = "switchboard.sqlite3"

const schema = `
CREATE TABLE IF NOT EXISTS message_replays (digest BLOB PRIMARY KEY) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS messages (
  seq INTEGER PRIMARY KEY,
  id TEXT NOT NULL UNIQUE,
  conversation_id TEXT NOT NULL,
  sender_id TEXT NOT NULL,
  client_message_id TEXT NOT NULL,
  storage_bytes INTEGER NOT NULL,
  created_at TEXT NOT NULL,
  attachment_ids BLOB NOT NULL,
  body BLOB NOT NULL
);
CREATE INDEX IF NOT EXISTS messages_conversation_seq ON messages(conversation_id, seq);
`

func Open(dataDir string) (*Store, error) {
	abs, err := filepath.Abs(dataDir)
	if err != nil {
		return nil, err
	}
	blobsDir := filepath.Join(abs, blobsDirName)
	if err := os.MkdirAll(blobsDir, 0o700); err != nil {
		return nil, err
	}
	path := filepath.Join(abs, databaseFileName)
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if err := f.Close(); err != nil {
		return nil, err
	}

	dsn := url.URL{Scheme: "file", Path: filepath.ToSlash(path), RawQuery: "_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)&_pragma=synchronous(FULL)"}
	db, err := sql.Open("sqlite", dsn.String())
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	s := &Store{db: db, blobsDir: blobsDir, maxConversationBytes: DefaultMaxConversationBytes}
	if err := s.openDatabase(abs); err != nil {
		db.Close()
		return nil, fmt.Errorf("open SQLite store: %w", err)
	}
	return s, nil
}

func (s *Store) Close() error { return s.db.Close() }

func (s *Store) openDatabase(dir string) error {
	if _, err := s.db.Exec(schema + metadataSchema + webhookSchema); err != nil {
		return err
	}
	var version int
	err := s.db.QueryRow("SELECT body FROM records WHERE kind='setting' AND id='schema'").Scan(&version)
	if errors.Is(err, sql.ErrNoRows) {
		if err := s.importLegacy(dir); err != nil {
			return err
		}
	} else if err != nil {
		return err
	}
	return s.restoreCommitted()
}

func (s *Store) restoreCommitted() error {
	state, err := s.loadMetadata()
	if err != nil {
		return err
	}
	if state.SchemaVersion != stateSchema {
		return fmt.Errorf("unsupported SQLite data version %d", state.SchemaVersion)
	}
	s.dirty = make(recordChanges)
	s.pendingWebhooks = nil
	s.discardWebhooks = false
	s.state = state
	s.agentByToken = make(map[string]string)
	s.regByToken = make(map[string]string)
	s.indexes = make(map[string]*conversationIndex)
	s.msgLoc = make(map[string]msgLoc)
	s.normaliseLocked()

	rows, err := s.db.Query(`SELECT seq,id,conversation_id,sender_id,client_message_id,storage_bytes,created_at,attachment_ids
                         FROM messages ORDER BY seq`)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		e := new(messageEntry)
		var convID string
		var createdAt, attachments []byte
		if err := rows.Scan(&e.Seq, &e.ID, &convID, &e.SenderID, &e.ClientMessageID, &e.StorageBytes, &createdAt, &attachments); err != nil {
			return err
		}
		if err := e.CreatedAt.UnmarshalText(createdAt); err != nil {
			return err
		}
		if err := json.Unmarshal(attachments, &e.AttachmentIDs); err != nil {
			return err
		}
		s.indexMessage(convID, e)
		s.state.NextSeq = max(s.state.NextSeq, e.Seq)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	for id := range s.state.Conversations {
		s.recomputeConversationLocked(id)
	}
	return nil
}

func entryForMessage(msg *model.Message) *messageEntry {
	e := &messageEntry{ID: msg.ID, Seq: msg.Seq, SenderID: msg.SenderID, CreatedAt: msg.CreatedAt,
		StorageBytes: msg.StorageBytes, ClientMessageID: msg.ClientMessageID}
	for _, att := range msg.Envelope.Attachments {
		e.AttachmentIDs = append(e.AttachmentIDs, att.AttachmentID)
	}
	return e
}

func insertMessage(tx *sql.Tx, msg *model.Message, importing bool) error {
	body, err := json.Marshal(msg)
	if err != nil {
		return err
	}
	e := entryForMessage(msg)
	ids, err := json.Marshal(e.AttachmentIDs)
	if err != nil {
		return err
	}
	createdAt, err := e.CreatedAt.MarshalText()
	if err != nil {
		return err
	}
	query := `INSERT INTO messages(seq,id,conversation_id,sender_id,client_message_id,storage_bytes,created_at,attachment_ids,body)
           VALUES(?,?,?,?,?,?,?,?,?)`
	if importing {
		query += " ON CONFLICT(id) DO NOTHING"
	}
	_, err = tx.Exec(query, e.Seq, e.ID, msg.ConversationID, e.SenderID, e.ClientMessageID, e.StorageBytes, string(createdAt), ids, body)
	return err
}

func (s *Store) readMessage(seq int64) (*model.Message, error) {
	var raw []byte
	if err := s.db.QueryRow("SELECT body FROM messages WHERE seq = ?", seq).Scan(&raw); err != nil {
		return nil, err
	}
	var msg model.Message
	if err := json.Unmarshal(raw, &msg); err != nil {
		return nil, err
	}
	return &msg, nil
}

func (s *Store) saveLocked() error { return s.persistLocked(nil, nil, nil) }

func messageDigest(msg *model.Message) []byte {
	return pqc.EnvelopeSigningDigest(&msg.Envelope, pqc.SigningMetadata{ConversationID: msg.ConversationID, SenderID: msg.SenderID})
}

func (s *Store) rejectReplay(digest []byte) error {
	var exists int
	if err := s.db.QueryRow("SELECT EXISTS(SELECT 1 FROM message_replays WHERE digest=?)", digest).Scan(&exists); err != nil {
		return err
	}
	if exists != 0 {
		return ErrMessageReplay
	}
	return nil
}

func (s *Store) persistLocked(msg *model.Message, digest []byte, removed []*messageEntry) error {
	if err := s.commitChanges(msg, digest, removed); err != nil {
		return errors.Join(err, s.restoreCommitted())
	}
	clear(s.dirty)
	s.pendingWebhooks = nil
	s.discardWebhooks = false
	return nil
}

func (s *Store) commitChanges(msg *model.Message, digest []byte, removed []*messageEntry) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if msg != nil {
		if _, err := tx.Exec("INSERT INTO message_replays(digest) VALUES(?)", digest); err != nil {
			return err
		}
		if err := insertMessage(tx, msg, false); err != nil {
			return err
		}
	}
	for _, e := range removed {
		if _, err := tx.Exec("DELETE FROM messages WHERE seq = ?", e.Seq); err != nil {
			return err
		}
	}
	if err := s.dirty.write(tx); err != nil {
		return err
	}
	if err := s.writeWebhookChanges(tx); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) importLegacy(dir string) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var state persistedState
	var oldTable bool
	if err := tx.QueryRow("SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE type='table' AND name='metadata')").Scan(&oldTable); err != nil {
		return err
	}
	if oldTable {
		var raw []byte
		err := tx.QueryRow("SELECT state FROM metadata WHERE singleton=1").Scan(&raw)
		if err == nil {
			if err := json.Unmarshal(raw, &state); err != nil {
				return err
			}
			if state.SchemaVersion != 4 {
				return fmt.Errorf("unsupported SQLite data version %d", state.SchemaVersion)
			}
			if err := backfillReplays(tx); err != nil {
				return err
			}
			if err := writeInitialMetadata(tx, state); err != nil {
				return err
			}
			if _, err := tx.Exec("DROP TABLE metadata"); err != nil {
				return err
			}
			return tx.Commit()
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		if _, err := tx.Exec("DROP TABLE metadata"); err != nil {
			return err
		}
	}
	raw, err := os.ReadFile(filepath.Join(dir, stateFileName))
	if err == nil {
		if err := json.Unmarshal(raw, &state); err != nil {
			return err
		}
		if state.SchemaVersion > 3 {
			return fmt.Errorf("unsupported legacy data version %d", state.SchemaVersion)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}

	add := func(msg *model.Message) error {
		if msg.ID == "" || msg.Seq <= 0 || state.Conversations[msg.ConversationID] == nil {
			return fmt.Errorf("invalid legacy message %q (sequence %d, conversation %q)", msg.ID, msg.Seq, msg.ConversationID)
		}
		if msg.StorageBytes <= 0 {
			body, err := json.Marshal(msg)
			if err != nil {
				return err
			}
			msg.StorageBytes = int64(len(body))
			for _, ref := range msg.Envelope.Attachments {
				if rec := state.Attachments[ref.AttachmentID]; rec != nil {
					msg.StorageBytes += rec.SizeBytes
				}
			}
		}
		state.NextSeq = max(state.NextSeq, msg.Seq)
		for _, ref := range msg.Envelope.Attachments {
			if rec := state.Attachments[ref.AttachmentID]; rec != nil && rec.MessageID == "" {
				rec.MessageID, rec.ConversationID = msg.ID, msg.ConversationID
			}
		}
		if err := insertMessage(tx, msg, true); err != nil {
			return err
		}
		_, err := tx.Exec("INSERT OR IGNORE INTO message_replays(digest) VALUES(?)", messageDigest(msg))
		return err
	}
	for _, msg := range state.LegacyMessages {
		if msg != nil {
			if err := add(msg); err != nil {
				return err
			}
		}
	}
	for id := range state.Conversations {
		if !validAttachmentID(id) {
			return fmt.Errorf("invalid legacy conversation id %q", id)
		}
		if err := importJSONL(filepath.Join(dir, logDirName, id+".jsonl"), id, add); err != nil {
			return err
		}
	}
	if err := writeInitialMetadata(tx, state); err != nil {
		return err
	}
	return tx.Commit()
}

func writeInitialMetadata(tx *sql.Tx, state persistedState) error {
	records := initialRecords(state)
	for _, event := range state.AuditEvents {
		records[recordKey{"audit", event.ID}] = event
	}
	return records.write(tx)
}

func backfillReplays(tx *sql.Tx) error {
	rows, err := tx.Query("SELECT body FROM messages")
	if err != nil {
		return err
	}
	defer rows.Close()
	insert, err := tx.Prepare("INSERT OR IGNORE INTO message_replays(digest) VALUES(?)")
	if err != nil {
		return err
	}
	defer insert.Close()
	for rows.Next() {
		var raw []byte
		if err := rows.Scan(&raw); err != nil {
			return err
		}
		var msg model.Message
		if err := json.Unmarshal(raw, &msg); err != nil {
			return err
		}
		if _, err := insert.Exec(messageDigest(&msg)); err != nil {
			return err
		}
	}
	return rows.Err()
}

func importJSONL(path, convID string, add func(*model.Message) error) error {
	f, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer f.Close()
	reader := bufio.NewReader(f)
	for line := 1; ; line++ {
		raw, readErr := reader.ReadBytes('\n')
		if readErr != nil && readErr != io.EOF {
			return readErr
		}
		if len(raw) == 0 {
			return nil
		}
		var msg model.Message
		if err := json.Unmarshal(raw, &msg); err != nil {
			// Legacy append wrote a whole line; a torn final write has no newline.
			if readErr == io.EOF {
				return nil
			}
			return fmt.Errorf("%s:%d: %w", path, line, err)
		}
		if msg.ConversationID != convID {
			return fmt.Errorf("%s:%d: wrong conversation %q", path, line, msg.ConversationID)
		}
		if err := add(&msg); err != nil {
			return fmt.Errorf("%s:%d: %w", path, line, err)
		}
		if readErr == io.EOF {
			return nil
		}
	}
}
