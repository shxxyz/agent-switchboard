package security

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/shxxyz/agent-switchboard/internal/store"
)

func TestGuard_RateLimit429AndAutoBanAndUnban(t *testing.T) {
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	cfg := st.GetSecurityConfig()
	cfg.RequestsPerSecond = 1
	cfg.Burst = 3
	cfg.AutoBanEnabled = true
	cfg.AutoBan429Threshold = 3
	cfg.AutoBanWindowSeconds = 60
	cfg.AutoBanDurationSeconds = 3600
	if err := st.UpdateSecurityConfig(cfg); err != nil {
		t.Fatal(err)
	}

	guard := NewGuard(st)
	handler := guard.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	doReq := func(remoteAddr, cfIP string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, "/api/v1/conversations", nil)
		req.RemoteAddr = remoteAddr
		if cfIP != "" {
			req.Header.Set("CF-Connecting-IP", cfIP)
		}
		rr := httptest.NewRecorder()
		handler.ServeHTTP(rr, req)
		return rr
	}

	// Simulate Cloudflare Tunnel forwarding traffic from attacker 198.51.100.77
	for i := 0; i < 3; i++ {
		rr := doReq("127.0.0.1:44444", "198.51.100.77")
		if rr.Code != http.StatusOK {
			t.Fatalf("burst req %d expected 200, got %d", i, rr.Code)
		}
	}

	// Next 3 requests exceed burst -> fast 429 with Retry-After, and 3rd triggers auto-ban!
	for i := 0; i < 3; i++ {
		rr := doReq("127.0.0.1:44444", "198.51.100.77")
		if rr.Code != http.StatusTooManyRequests {
			t.Fatalf("429 req %d expected 429, got %d", i, rr.Code)
		}
		if rr.Header().Get("Retry-After") == "" {
			t.Fatal("expected Retry-After header on 429")
		}
	}

	// Subsequent request from same CF-Connecting-IP must be immediately blacklisted (403)!
	rr := doReq("127.0.0.1:44444", "198.51.100.77")
	if rr.Code != http.StatusForbidden {
		t.Fatalf("expected 403 after auto-ban, got %d", rr.Code)
	}

	// Different IP through same tunnel is unaffected!
	rrOther := doReq("127.0.0.1:44444", "198.51.100.88")
	if rrOther.Code != http.StatusOK {
		t.Fatalf("expected clean IP to get 200, got %d", rrOther.Code)
	}

	// Verify ban is persisted and unbannable via store (WebUI path)
	bans := st.ListIPBans()
	if len(bans) != 1 || bans[0].Target != "198.51.100.77" || bans[0].Source != "auto_rate_limit" {
		t.Fatalf("unexpected bans: %+v", bans)
	}
	if err := st.DeleteIPBan(bans[0].ID); err != nil {
		t.Fatal(err)
	}

	// After unban, IP is no longer 403
	rrAfter := doReq("127.0.0.1:44444", "198.51.100.77")
	if rrAfter.Code == http.StatusForbidden {
		t.Fatalf("expected unbanned IP not to get 403, got %d", rrAfter.Code)
	}
}

func TestGuard_UntrustedProxyCannotSpoofCFHeader(t *testing.T) {
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	guard := NewGuard(st)

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.RemoteAddr = "203.0.113.9:51234" // Public IP, NOT in TrustedProxies
	req.Header.Set("CF-Connecting-IP", "127.0.0.1")

	if got := guard.ClientIP(req); got != "203.0.113.9" {
		t.Fatalf("spoofed CF-Connecting-IP was trusted! got=%q want=%q", got, "203.0.113.9")
	}

	// CIDR ban blocks entire subnet
	if _, err := st.UpsertIPBan("203.0.113.0/24", "scanner subnet", "manual", nil); err != nil {
		t.Fatal(err)
	}
	handler := guard.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	rr := httptest.NewRecorder()
	handler.ServeHTTP(rr, req)
	if rr.Code != http.StatusForbidden {
		t.Fatalf("expected CIDR ban to return 403, got %d", rr.Code)
	}
}
