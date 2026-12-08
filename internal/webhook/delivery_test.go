package webhook

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/shxxyz/agent-switchboard/internal/events"
	"github.com/shxxyz/agent-switchboard/internal/model"
)

type captureTransport func(*http.Request) (*http.Response, error)

func (fn captureTransport) RoundTrip(r *http.Request) (*http.Response, error) { return fn(r) }

func TestDispatcherSignsEventMetadata(t *testing.T) {
	cfg := Config{URL: "https://receiver.example/events", Enabled: true, Secret: "test-secret", Authorization: "Bearer receive-secret"}
	d := New()
	var req *http.Request
	d.client.Transport = captureTransport(func(r *http.Request) (*http.Response, error) {
		req = r
		return &http.Response{StatusCode: http.StatusNoContent, Body: http.NoBody}, nil
	})
	n := NewNotification("wh_test", events.Event{
		Type: "message.created", Seq: 3, ConversationID: "conv_1", ID: "alice",
		Payload: &model.Message{ID: "msg_123", Metadata: map[string]string{"private": "do not serialize"}},
	})
	if result := d.deliver(context.Background(), cfg, n); result.Error != "" {
		t.Fatal(result.Error)
	}
	defer req.Body.Close()
	raw, err := io.ReadAll(req.Body)
	if err != nil {
		t.Fatal(err)
	}
	var event struct {
		Type       string            `json:"type"`
		Seq        int64             `json:"seq"`
		Payload    map[string]string `json:"payload"`
		DeliveryID string            `json:"delivery_id"`
	}
	if err := json.Unmarshal(raw, &event); err != nil {
		t.Fatal(err)
	}
	if req.Method != http.MethodPost || event.Type != "message.created" || event.Seq != 3 || event.DeliveryID != "wh_test" || req.Header.Get("X-Switchboard-Delivery-ID") != event.DeliveryID ||
		len(event.Payload) != 1 || event.Payload["message_id"] != "msg_123" {
		t.Fatalf("unexpected webhook: %s", raw)
	}
	timestamp := req.Header.Get("X-Switchboard-Timestamp")
	mac := hmac.New(sha256.New, []byte(cfg.Secret))
	mac.Write(append([]byte(timestamp+"."), raw...))
	if timestamp == "" || req.Header.Get("X-Switchboard-Signature") != "sha256="+hex.EncodeToString(mac.Sum(nil)) {
		t.Fatal("missing or invalid signature")
	}
	if strings.Contains(string(raw), "do not serialize") || strings.Contains(string(raw), cfg.Authorization) {
		t.Fatal("message metadata or receiver credential leaked into the body")
	}
	if req.Header.Get("Authorization") != cfg.Authorization {
		t.Fatal("event delivery missed the configured Authorization header")
	}
	if result := d.Test(context.Background(), cfg, "wh_probe"); result.Error != "" || req.Header.Get("Authorization") != cfg.Authorization {
		t.Fatal("test delivery missed the configured Authorization header")
	}
	cfg.Authorization = ""
	if result := d.Test(context.Background(), cfg, "wh_unconfigured"); result.Error != "" || req.Header.Get("Authorization") != "" {
		t.Fatal("test delivery attached Authorization without a configured value")
	}
}

func TestValidateURL(t *testing.T) {
	for _, raw := range []string{"http://receiver.example", "https://127.0.0.1", "https://169.254.169.254", "https://[::ffff:10.11.12.13]", "https://[64:ff9b::a00:1]", "https://user:pass@receiver.example", "https://receiver.example:99999"} {
		if err := ValidateURL(raw); err == nil {
			t.Errorf("accepted %q", raw)
		}
	}
	if err := ValidateURL("https://receiver.example/hooks"); err != nil {
		t.Fatal(err)
	}
}
