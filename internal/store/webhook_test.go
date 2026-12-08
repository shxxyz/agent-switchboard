package store

import (
	"testing"
	"time"

	"github.com/shxxyz/agent-switchboard/internal/pqc"
	"github.com/shxxyz/agent-switchboard/internal/webhook"
)

func TestWebhookOutboxSurvivesRestartAndRetries(t *testing.T) {
	dir := t.TempDir()
	st, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	const endpoint = "https://receiver.example/inbox"
	if _, err := st.ConfigureWebhook(endpoint, true, false, nil); err != nil {
		t.Fatal(err)
	}
	_, raw, err := st.CreateRegistrationToken("test", "agent-a", 3600)
	if err != nil {
		t.Fatal(err)
	}
	key, err := pqc.GenerateKeyBundle("test")
	if err != nil {
		t.Fatal(err)
	}
	register := func() error {
		_, err := st.RegisterAgent(RegisterAgentInput{Token: raw, ID: "agent-a", PublicKeys: []pqc.PublicKeyBundle{key.Public()}})
		return err
	}
	if _, err := st.db.Exec(`CREATE TEMP TRIGGER fail_outbox BEFORE INSERT ON webhook_outbox
   BEGIN SELECT RAISE(ABORT,'outbox unavailable'); END`); err != nil {
		t.Fatal(err)
	}
	if err := register(); err == nil {
		t.Fatal("registration committed without its outbox event")
	}
	if _, err := st.AuthenticateAgent(raw); err == nil {
		t.Fatal("failed registration left an active agent")
	}
	if _, err := st.db.Exec("DROP TRIGGER fail_outbox"); err != nil {
		t.Fatal(err)
	}
	if err := register(); err != nil {
		t.Fatal(err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	st, err = Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	now := time.Now().UTC()
	original, _, err := st.NextWebhook(now)
	if err != nil || original.DeliveryID == "" || original.Type != "agent.registered" || original.Payload != nil {
		t.Fatalf("unexpected queued notification: %+v, %v", original, err)
	}
	later := now.Add(time.Minute)
	if err := st.CompleteWebhook(original, webhook.Result{At: now, Event: original.Type, Status: 503, Error: "try again", Attempts: 1, NextAttempt: &later}); err != nil {
		t.Fatal(err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	st, err = Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	early, _, err := st.NextWebhook(now)
	if err != nil || early.DeliveryID != "" {
		t.Fatalf("retry became due too soon: %+v, %v", early, err)
	}
	retry, _, err := st.NextWebhook(later)
	if err != nil || retry.DeliveryID != original.DeliveryID || retry.Attempts != 1 {
		t.Fatalf("retry changed across restart: %+v, %v", retry, err)
	}
	if err := st.CompleteWebhook(retry, webhook.Result{At: later, Event: retry.Type, Status: 204, Attempts: 2}); err != nil {
		t.Fatal(err)
	}
	empty, _, err := st.NextWebhook(later)
	if err != nil || empty.DeliveryID != "" {
		t.Fatalf("delivered job remains queued: %+v, %v", empty, err)
	}
	_, last, err := st.WebhookStatus()
	if err != nil || last == nil || last.Attempts != 2 || last.Status != 204 {
		t.Fatalf("unexpected delivery status: %+v, %v", last, err)
	}
}
