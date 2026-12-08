package store

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"sort"

	"github.com/shxxyz/agent-switchboard/internal/model"
)

const metadataSchema = `
CREATE TABLE IF NOT EXISTS records (
 kind TEXT NOT NULL,
 id TEXT NOT NULL,
 body BLOB NOT NULL,
 UNIQUE(kind,id)
);
`

type recordKey struct{ kind, id string }
type recordChanges map[recordKey]any

type adminCredentials struct{ Hash, Salt string }

func (s *Store) changed(kind, id string, value any) {
	s.dirty[recordKey{kind, id}] = value
}

func (changes recordChanges) write(tx *sql.Tx) error {
	for key, value := range changes {
		if value == nil {
			if _, err := tx.Exec("DELETE FROM records WHERE kind=? AND id=?", key.kind, key.id); err != nil {
				return err
			}
			continue
		}
		raw, err := json.Marshal(value)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(`INSERT INTO records(kind,id,body) VALUES(?,?,?)
   ON CONFLICT(kind,id) DO UPDATE SET body=excluded.body`, key.kind, key.id, raw); err != nil {
			return err
		}
	}
	return nil
}

func addRecords[T any](records recordChanges, kind string, values map[string]*T) {
	for id, value := range values {
		if value != nil {
			records[recordKey{kind, id}] = value
		}
	}
}

func initialRecords(state persistedState) recordChanges {
	records := recordChanges{
		{"setting", "schema"}:   stateSchema,
		{"setting", "next_seq"}: state.NextSeq,
		{"setting", "admin"}:    adminCredentials{state.AdminPasswordHash, state.AdminPasswordSalt},
		{"setting", "security"}: state.SecurityConfig,
		{"setting", "webhook"}:  state.Webhook,
	}
	addRecords(records, "token", state.RegistrationTokens)
	addRecords(records, "agent", state.Agents)
	addRecords(records, "conversation", state.Conversations)
	addRecords(records, "attachment", state.Attachments)
	addRecords(records, "ban", state.IPBans)
	return records
}

func loadRecord[T any](raw []byte, id string, values map[string]*T) error {
	var value T
	if err := json.Unmarshal(raw, &value); err != nil {
		return err
	}
	values[id] = &value
	return nil
}

func (s *Store) loadMetadata() (persistedState, error) {
	state := persistedState{
		RegistrationTokens: make(map[string]*model.RegistrationToken),
		Agents:             make(map[string]*model.Agent), Conversations: make(map[string]*model.Conversation),
		Attachments: make(map[string]*model.AttachmentRecord), IPBans: make(map[string]*model.IPBan),
	}
	rows, err := s.db.Query("SELECT kind,id,body FROM records WHERE kind != 'historical_key'")
	if err != nil {
		return state, err
	}
	defer rows.Close()
	for rows.Next() {
		var kind, id string
		var raw []byte
		if err := rows.Scan(&kind, &id, &raw); err != nil {
			return state, err
		}
		switch kind {
		case "setting":
			switch id {
			case "schema":
				err = json.Unmarshal(raw, &state.SchemaVersion)
			case "next_seq":
				err = json.Unmarshal(raw, &state.NextSeq)
			case "admin":
				var creds adminCredentials
				err = json.Unmarshal(raw, &creds)
				state.AdminPasswordHash, state.AdminPasswordSalt = creds.Hash, creds.Salt
			case "security":
				err = json.Unmarshal(raw, &state.SecurityConfig)
			case "webhook":
				err = json.Unmarshal(raw, &state.Webhook)
			}
		case "token":
			err = loadRecord(raw, id, state.RegistrationTokens)
		case "agent":
			err = loadRecord(raw, id, state.Agents)
		case "conversation":
			err = loadRecord(raw, id, state.Conversations)
		case "attachment":
			err = loadRecord(raw, id, state.Attachments)
		case "ban":
			err = loadRecord(raw, id, state.IPBans)
		case "audit":
			var event model.AuditEvent
			err = json.Unmarshal(raw, &event)
			state.AuditEvents = append(state.AuditEvents, event)
		}
		if err != nil {
			return state, fmt.Errorf("read %s %q: %w", kind, id, err)
		}
	}
	sort.Slice(state.AuditEvents, func(i, j int) bool { return state.AuditEvents[i].Timestamp.Before(state.AuditEvents[j].Timestamp) })
	return state, rows.Err()
}
