package store

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/shxxyz/agent-switchboard/internal/events"
	"github.com/shxxyz/agent-switchboard/internal/webhook"
)

func (s *Store) WebhookConfig() webhook.Config {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.state.Webhook
}

func (s *Store) ConfigureWebhook(rawURL string, enabled, rotate bool, authorization *string) (webhook.Config, error) {
	rawURL = strings.TrimSpace(rawURL)
	if len(rawURL) > 2048 {
		return webhook.Config{}, fmt.Errorf("%w: webhook URL is too long", ErrInvalidArgument)
	}
	if rawURL != "" || enabled {
		if err := webhook.ValidateURL(rawURL); err != nil {
			return webhook.Config{}, fmt.Errorf("%w: %v", ErrInvalidArgument, err)
		}
	}
	var header string
	if authorization != nil {
		raw := *authorization
		if len(raw) > 4096 || strings.IndexFunc(raw, func(r rune) bool { return r < ' ' || r > '~' }) >= 0 {
			return webhook.Config{}, fmt.Errorf("%w: Authorization must be a single line of up to 4096 printable ASCII characters", ErrInvalidArgument)
		}
		header = strings.TrimSpace(raw)
		if header != "" && rawURL == "" {
			return webhook.Config{}, fmt.Errorf("%w: set a webhook URL before adding Authorization", ErrInvalidArgument)
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	current := s.state.Webhook
	cfg := webhook.Config{URL: rawURL, Enabled: enabled}
	if rawURL != "" {
		if current.URL == rawURL {
			cfg.Authorization = current.Authorization
		}
		if authorization != nil {
			cfg.Authorization = header
		}
		cfg.Secret = current.Secret
		if rotate || cfg.Secret == "" || current.URL != rawURL {
			cfg.Secret = RandomToken("sb_wh_", 32)
		}
	}
	cfg.UpdatedAt = current.UpdatedAt
	if cfg == current {
		return cfg, nil
	}
	cfg.UpdatedAt = time.Now().UTC()
	s.state.Webhook = cfg
	s.discardWebhooks = current.URL != cfg.URL
	s.changed("setting", "webhook", cfg)
	if err := s.saveLocked(); err != nil {
		return webhook.Config{}, err
	}
	return cfg, nil
}

const webhookSchema = `
CREATE TABLE IF NOT EXISTS webhook_outbox (
  id TEXT NOT NULL UNIQUE,
  body BLOB NOT NULL,
  attempts INTEGER NOT NULL DEFAULT 0,
  next_attempt INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS webhook_outbox_due ON webhook_outbox(next_attempt);
CREATE TABLE IF NOT EXISTS webhook_status (
 singleton INTEGER PRIMARY KEY CHECK(singleton=1),
 body BLOB NOT NULL
);
`

func (s *Store) queueWebhook(event events.Event) {
	if !s.state.Webhook.Enabled {
		return
	}
	s.pendingWebhooks = append(s.pendingWebhooks, webhook.NewNotification(randomID("wh_"), event))
}

func (s *Store) writeWebhookChanges(tx *sql.Tx) error {
	if s.discardWebhooks {
		if _, err := tx.Exec("DELETE FROM webhook_outbox"); err != nil {
			return err
		}
		if _, err := tx.Exec("DELETE FROM webhook_status"); err != nil {
			return err
		}
	}
	for _, n := range s.pendingWebhooks {
		body, err := json.Marshal(n)
		if err != nil {
			return err
		}
		if _, err := tx.Exec("INSERT INTO webhook_outbox(id,body,next_attempt) VALUES(?,?,?)", n.DeliveryID, body, n.Timestamp.UnixMilli()); err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) NextWebhook(now time.Time) (webhook.Delivery, webhook.Config, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	cfg := s.state.Webhook
	var job webhook.Delivery
	if !cfg.Enabled {
		return job, cfg, nil
	}
	var body []byte
	err := s.db.QueryRow(`SELECT body,attempts FROM webhook_outbox
  WHERE next_attempt <= ? ORDER BY next_attempt,rowid LIMIT 1`, now.UnixMilli()).Scan(&body, &job.Attempts)
	if errors.Is(err, sql.ErrNoRows) {
		return job, cfg, nil
	}
	if err != nil {
		return job, cfg, err
	}
	err = json.Unmarshal(body, &job.Notification)
	return job, cfg, err
}

func (s *Store) CompleteWebhook(job webhook.Delivery, result webhook.Result) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var updated sql.Result
	if result.NextAttempt != nil {
		updated, err = tx.Exec("UPDATE webhook_outbox SET attempts=?,next_attempt=? WHERE id=?", result.Attempts, result.NextAttempt.UnixMilli(), job.DeliveryID)
	} else {
		updated, err = tx.Exec("DELETE FROM webhook_outbox WHERE id=?", job.DeliveryID)
	}
	if err != nil {
		return err
	}
	count, err := updated.RowsAffected()
	if err != nil || count == 0 {
		return err
	} // Destination changed while the request was in flight.
	if err := saveWebhookStatus(tx, result); err != nil {
		return err
	}
	return tx.Commit()
}

type webhookStatusWriter interface {
	Exec(string, ...any) (sql.Result, error)
}

func saveWebhookStatus(db webhookStatusWriter, result webhook.Result) error {
	raw, err := json.Marshal(result)
	if err != nil {
		return err
	}
	_, err = db.Exec(`INSERT INTO webhook_status(singleton,body) VALUES(1,?)
   ON CONFLICT(singleton) DO UPDATE SET body=excluded.body`, raw)
	return err
}

func (s *Store) WebhookStatus() (webhook.Config, *webhook.Result, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	cfg := s.state.Webhook
	var raw []byte
	err := s.db.QueryRow("SELECT body FROM webhook_status WHERE singleton=1").Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return cfg, nil, nil
	}
	if err != nil {
		return cfg, nil, err
	}
	var result webhook.Result
	if err := json.Unmarshal(raw, &result); err != nil {
		return cfg, nil, err
	}
	return cfg, &result, nil
}

func (s *Store) RecordWebhookTest(cfg webhook.Config, result webhook.Result) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if cfg != s.state.Webhook {
		return nil
	}
	return saveWebhookStatus(s.db, result)
}
