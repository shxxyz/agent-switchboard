package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/shxxyz/agent-switchboard/internal/security"
	"github.com/shxxyz/agent-switchboard/internal/store"
)

func TestAdminWebhookConfig(t *testing.T) {
	dir := t.TempDir()
	st, err := store.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	auth, _, err := security.NewAdminAuth(st, "webhook-test-password")
	if err != nil {
		t.Fatal(err)
	}
	srv := NewServer(st, auth, ServerOptions{})
	const path = "/admin/api/webhook"
	req := httptest.NewRequest(http.MethodGet, path, nil)
	res := httptest.NewRecorder()
	srv.PublicHandler().ServeHTTP(res, req)
	if res.Code != http.StatusNotFound {
		t.Fatalf("public endpoint returned %d", res.Code)
	}
	res = httptest.NewRecorder()
	srv.AdminHandler().ServeHTTP(res, req)
	if res.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated admin endpoint returned %d", res.Code)
	}

	call := func(method, body string) (int, webhookView) {
		t.Helper()
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer webhook-test-password")
		res := httptest.NewRecorder()
		srv.AdminHandler().ServeHTTP(res, req)
		var view webhookView
		if err := json.Unmarshal(res.Body.Bytes(), &view); err != nil {
			t.Fatal(err)
		}
		return res.Code, view
	}
	status, _ := call(http.MethodPut, `{"url":"https://127.0.0.1","enabled":true}`)
	if status != http.StatusBadRequest {
		t.Fatalf("private URL returned %d", status)
	}
	const receiver = "https://receiver.example/events"
	status, configured := call(http.MethodPut, `{"url":"https://receiver.example/events","enabled":true}`)
	if status != http.StatusOK || !configured.Enabled || configured.URL != receiver || configured.Secret == "" {
		t.Fatalf("unexpected configuration: status=%d, enabled=%t, url=%q", status, configured.Enabled, configured.URL)
	}
	status, view := call(http.MethodGet, "")
	if status != http.StatusOK || !view.Enabled || view.URL != receiver || view.Secret != "" {
		t.Fatal("GET must return configuration without a signing secret")
	}
	status, rotated := call(http.MethodPut, `{"url":"https://receiver.example/events","enabled":false,"rotate_secret":true}`)
	if status != http.StatusOK || rotated.Enabled || rotated.Secret == "" || rotated.Secret == configured.Secret {
		t.Fatal("rotation did not return a new secret or disable the webhook")
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := store.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	saved := reopened.WebhookConfig()
	if saved.URL != receiver || saved.Enabled || saved.Secret != rotated.Secret {
		t.Fatal("configuration did not survive reopening SQLite")
	}
}
