package security

import (
	"fmt"
	"math"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/shxxyz/agent-switchboard/internal/model"
	"github.com/shxxyz/agent-switchboard/internal/store"
)

var (
	prealloc403Body = []byte(`{"error":"ip_blacklisted","message":"Your IP address is blacklisted."}` + "\n")
)

type compiledBan struct {
	id        string
	target    string
	isPrefix  bool
	addr      netip.Addr
	prefix    netip.Prefix
	expiresAt *time.Time
}

type ipBucket struct {
	mu           sync.Mutex
	tokens       float64
	lastRefill   time.Time
	strikes429   []time.Time
	authFailures []time.Time
	lastSeen     time.Time
}

// MetricsSnapshot exposes live traffic & DDoS protection counters for the WebUI.
type MetricsSnapshot struct {
	TotalRequests     int64 `json:"total_requests"`
	RateLimited429    int64 `json:"rate_limited_429"`
	Blacklisted403    int64 `json:"blacklisted_403"`
	AutoBansTriggered int64 `json:"auto_bans_triggered"`
	ActiveTrackedIPs  int   `json:"active_tracked_ips"`
}

// Guard is the outer-most high-speed HTTP security middleware implementing:
// 1. Trusted-proxy-aware Client IP extraction (Cloudflare Tunnel CF-Connecting-IP / X-Forwarded-For)
// 2. O(1) exact-IP + CIDR blacklist blocking (pre-allocated 403 before body parsing)
// 3. Per-IP in-memory token-bucket rate limiting with fast HTTP 429 + Retry-After
// 4. Automatic blacklisting of abusive IPs exceeding 429 or auth-failure thresholds
type Guard struct {
	st *store.Store

	mu             sync.RWMutex
	cfg            model.SecurityConfig
	trustedProxies []netip.Prefix
	allowExact     map[netip.Addr]struct{}
	allowPrefixes  []netip.Prefix
	banExact       map[netip.Addr]compiledBan
	banPrefixes    []compiledBan

	bucketsMu sync.Mutex
	buckets   map[string]*ipBucket

	totalReqs  atomic.Int64
	total429   atomic.Int64
	total403   atomic.Int64
	totalAutoB atomic.Int64
}

// NewGuard initializes a Guard synced with the Store's security config and IP blacklist.
func NewGuard(st *store.Store) *Guard {
	g := &Guard{
		st:      st,
		buckets: make(map[string]*ipBucket),
	}
	g.ReloadConfig(st.GetSecurityConfig())
	g.ReloadBans()
	st.SetSecurityCallbacks(
		func() { g.ReloadBans() },
		func(cfg model.SecurityConfig) { g.ReloadConfig(cfg) },
	)
	return g
}

// ReloadConfig compiles trusted proxy CIDRs and IP allowlist entries.
func (g *Guard) ReloadConfig(cfg model.SecurityConfig) {
	trusted := parsePrefixes(cfg.TrustedProxies)
	allowExact := make(map[netip.Addr]struct{})
	var allowPrefixes []netip.Prefix
	for _, entry := range cfg.Allowlist {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		if p, err := netip.ParsePrefix(entry); err == nil {
			allowPrefixes = append(allowPrefixes, p.Masked())
		} else if a, err := netip.ParseAddr(entry); err == nil {
			allowExact[a.Unmap()] = struct{}{}
		}
	}

	g.mu.Lock()
	g.cfg = cfg
	g.trustedProxies = trusted
	g.allowExact = allowExact
	g.allowPrefixes = allowPrefixes
	g.mu.Unlock()
}

// ReloadBans compiles all active IP/CIDR bans into fast lookup structures.
func (g *Guard) ReloadBans() {
	bans := g.st.ListIPBans()
	now := time.Now().UTC()

	exact := make(map[netip.Addr]compiledBan)
	var prefixes []compiledBan

	for _, b := range bans {
		if b.IsExpired(now) {
			continue
		}
		target := strings.TrimSpace(b.Target)
		if p, err := netip.ParsePrefix(target); err == nil {
			prefixes = append(prefixes, compiledBan{
				id:        b.ID,
				target:    target,
				isPrefix:  true,
				prefix:    p.Masked(),
				expiresAt: b.ExpiresAt,
			})
		} else if a, err := netip.ParseAddr(target); err == nil {
			a = a.Unmap()
			exact[a] = compiledBan{
				id:        b.ID,
				target:    target,
				isPrefix:  false,
				addr:      a,
				expiresAt: b.ExpiresAt,
			}
		}
	}

	g.mu.Lock()
	g.banExact = exact
	g.banPrefixes = prefixes
	g.mu.Unlock()
}

// ClientIP safely extracts the real client IP, honoring CF-Connecting-IP / X-Forwarded-For
// ONLY when the direct peer (RemoteAddr) is within TrustedProxies (e.g. cloudflared/Docker).
func (g *Guard) ClientIP(r *http.Request) string {
	remoteAddr := extractAddr(r.RemoteAddr)
	if !remoteAddr.IsValid() {
		return r.RemoteAddr
	}
	remoteAddr = remoteAddr.Unmap()

	g.mu.RLock()
	trusted := g.trustedProxies
	g.mu.RUnlock()

	if isInPrefixes(remoteAddr, trusted) {
		// 1. Cloudflare Tunnel authoritative header
		if cfIP := strings.TrimSpace(r.Header.Get("CF-Connecting-IP")); cfIP != "" {
			if a, err := netip.ParseAddr(cfIP); err == nil {
				return a.Unmap().String()
			}
		}
		// 2. True-Client-IP
		if tcIP := strings.TrimSpace(r.Header.Get("True-Client-IP")); tcIP != "" {
			if a, err := netip.ParseAddr(tcIP); err == nil {
				return a.Unmap().String()
			}
		}
		// 3. Right-most non-trusted IP in X-Forwarded-For
		if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
			parts := strings.Split(xff, ",")
			for i := len(parts) - 1; i >= 0; i-- {
				cand := strings.TrimSpace(parts[i])
				if a, err := netip.ParseAddr(cand); err == nil {
					a = a.Unmap()
					if !isInPrefixes(a, trusted) {
						return a.String()
					}
				}
			}
			// If every hop in XFF was private/trusted, use the left-most valid IP.
			for _, part := range parts {
				if a, err := netip.ParseAddr(strings.TrimSpace(part)); err == nil {
					return a.Unmap().String()
				}
			}
		}
	}
	return remoteAddr.String()
}

// Middleware wraps an http.Handler with fast blacklist blocking and 429 rate limiting.
func (g *Guard) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Always allow container healthcheck on loopback without burning rate budget.
		if r.URL.Path == "/healthz" {
			next.ServeHTTP(w, r)
			return
		}

		g.totalReqs.Add(1)
		ipStr := g.ClientIP(r)
		addr, err := netip.ParseAddr(ipStr)
		hasAddr := err == nil
		if hasAddr {
			addr = addr.Unmap()
		}

		// Step 1: Allowlist bypasses both blacklist and rate limiting (protects admin lockouts).
		if hasAddr && g.isAllowlisted(addr) {
			next.ServeHTTP(w, r)
			return
		}

		// Step 2: Fast in-memory IP Blacklist check BEFORE reading body or parsing JSON.
		if hasAddr {
			if banID, blocked := g.checkBlacklist(addr); blocked {
				g.total403.Add(1)
				go g.st.IncrementBanHit(banID)
				w.Header().Set("Content-Type", "application/json")
				w.Header().Set("Connection", "close")
				w.WriteHeader(http.StatusForbidden)
				_, _ = w.Write(prealloc403Body)
				return
			}
		}

		// Step 3: Fast per-IP token-bucket Rate Limiter -> HTTP 429 + Auto-Ban.
		if allowed, remaining, limit, retryAfter := g.allowRequest(ipStr); !allowed {
			g.total429.Add(1)
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Retry-After", strconv.Itoa(retryAfter))
			w.Header().Set("X-RateLimit-Limit", strconv.Itoa(limit))
			w.Header().Set("X-RateLimit-Remaining", "0")
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = fmt.Fprintf(w, `{"error":"rate_limit_exceeded","message":"Too many requests; slow down.","retry_after":%d}`+"\n", retryAfter)
			return
		} else if limit > 0 {
			w.Header().Set("X-RateLimit-Limit", strconv.Itoa(limit))
			w.Header().Set("X-RateLimit-Remaining", strconv.Itoa(remaining))
		}

		next.ServeHTTP(w, r)
	})
}

// RecordAuthFailure tracks failed auth attempts from an IP and auto-bans brute-forcers.
func (g *Guard) RecordAuthFailure(r *http.Request, reason string) {
	ipStr := g.ClientIP(r)
	if a, err := netip.ParseAddr(ipStr); err == nil && g.isAllowlisted(a.Unmap()) {
		return
	}

	g.mu.RLock()
	cfg := g.cfg
	g.mu.RUnlock()

	g.st.RecordAudit("auth_failed", ipStr, "", reason)
	if !cfg.AutoBanEnabled || cfg.AuthFailBanThreshold <= 0 {
		return
	}

	now := time.Now().UTC()
	window := 5 * time.Minute
	b := g.getOrCreateBucket(ipStr, float64(cfg.Burst), now)
	b.mu.Lock()
	b.authFailures = pruneWindow(append(b.authFailures, now), now.Add(-window))
	count := len(b.authFailures)
	if count >= cfg.AuthFailBanThreshold {
		b.authFailures = nil
		b.mu.Unlock()
		g.triggerAutoBan(ipStr, "auto_auth_fail", fmt.Sprintf("Exceeded %d failed auth attempts in 5m (%s)", count, reason), cfg.AutoBanDurationSeconds)
		return
	}
	b.mu.Unlock()
}

// Metrics returns a point-in-time snapshot of live security counters.
func (g *Guard) Metrics() MetricsSnapshot {
	g.bucketsMu.Lock()
	active := len(g.buckets)
	g.bucketsMu.Unlock()
	return MetricsSnapshot{
		TotalRequests:     g.totalReqs.Load(),
		RateLimited429:    g.total429.Load(),
		Blacklisted403:    g.total403.Load(),
		AutoBansTriggered: g.totalAutoB.Load(),
		ActiveTrackedIPs:  active,
	}
}

// CleanupStaleBuckets evicts idle IP buckets to keep memory bounded under DDoS scans.
func (g *Guard) CleanupStaleBuckets(maxIdle time.Duration) {
	cutoff := time.Now().UTC().Add(-maxIdle)
	g.bucketsMu.Lock()
	for ip, b := range g.buckets {
		b.mu.Lock()
		stale := b.lastSeen.Before(cutoff)
		b.mu.Unlock()
		if stale {
			delete(g.buckets, ip)
		}
	}
	g.bucketsMu.Unlock()
}

func (g *Guard) isAllowlisted(addr netip.Addr) bool {
	g.mu.RLock()
	defer g.mu.RUnlock()
	if _, ok := g.allowExact[addr]; ok {
		return true
	}
	return isInPrefixes(addr, g.allowPrefixes)
}

func (g *Guard) checkBlacklist(addr netip.Addr) (string, bool) {
	now := time.Now().UTC()
	g.mu.RLock()
	defer g.mu.RUnlock()
	if b, ok := g.banExact[addr]; ok {
		if b.expiresAt == nil || now.Before(*b.expiresAt) {
			return b.id, true
		}
	}
	for _, b := range g.banPrefixes {
		if b.prefix.Contains(addr) {
			if b.expiresAt == nil || now.Before(*b.expiresAt) {
				return b.id, true
			}
		}
	}
	return "", false
}

func (g *Guard) allowRequest(ipStr string) (allowed bool, remaining int, limit int, retryAfter int) {
	g.mu.RLock()
	cfg := g.cfg
	g.mu.RUnlock()

	if !cfg.RateLimitEnabled {
		return true, 0, 0, 0
	}

	now := time.Now().UTC()
	burst := float64(cfg.Burst)
	if burst < 1 {
		burst = 1
	}
	rps := cfg.RequestsPerSecond
	if rps <= 0 {
		rps = 1
	}

	b := g.getOrCreateBucket(ipStr, burst, now)
	b.mu.Lock()
	elapsed := now.Sub(b.lastRefill).Seconds()
	if elapsed > 0 {
		b.tokens = math.Min(burst, b.tokens+elapsed*rps)
		b.lastRefill = now
	}
	b.lastSeen = now

	if b.tokens >= 1.0 {
		b.tokens -= 1.0
		rem := int(math.Floor(b.tokens))
		b.mu.Unlock()
		return true, rem, cfg.Burst, 0
	}

	// Rate limit exceeded -> calculate Retry-After and record 429 strike.
	need := 1.0 - b.tokens
	waitSec := int(math.Ceil(need / rps))
	if waitSec < 1 {
		waitSec = 1
	}

	shouldAutoBan := false
	strikeCount := 0
	if cfg.AutoBanEnabled && cfg.AutoBan429Threshold > 0 {
		win := time.Duration(cfg.AutoBanWindowSeconds) * time.Second
		if win < 5*time.Second {
			win = 60 * time.Second
		}
		b.strikes429 = pruneWindow(append(b.strikes429, now), now.Add(-win))
		strikeCount = len(b.strikes429)
		if strikeCount >= cfg.AutoBan429Threshold {
			shouldAutoBan = true
			b.strikes429 = nil
		}
	}
	b.mu.Unlock()

	if shouldAutoBan {
		g.triggerAutoBan(ipStr, "auto_rate_limit",
			fmt.Sprintf("Auto-banned after %d HTTP 429 rate-limit violations within %ds", strikeCount, cfg.AutoBanWindowSeconds),
			cfg.AutoBanDurationSeconds)
	} else if strikeCount == 1 || strikeCount%5 == 0 {
		// Sample audit logs so a DDoS flood doesn't spam audit storage.
		g.st.RecordAudit("rate_limit_429", ipStr, "", fmt.Sprintf("HTTP 429 rate limit exceeded (strikes: %d/%d)", strikeCount, cfg.AutoBan429Threshold))
	}

	return false, 0, cfg.Burst, waitSec
}

func (g *Guard) triggerAutoBan(ipStr, source, reason string, durationSec int) {
	var exp *time.Time
	if durationSec > 0 {
		t := time.Now().UTC().Add(time.Duration(durationSec) * time.Second)
		exp = &t
	}
	g.totalAutoB.Add(1)
	// UpsertIPBan invokes ReloadBans via callback immediately.
	_, _ = g.st.UpsertIPBan(ipStr, reason, source, exp)
}

func (g *Guard) getOrCreateBucket(ipStr string, initialTokens float64, now time.Time) *ipBucket {
	g.bucketsMu.Lock()
	b, ok := g.buckets[ipStr]
	if !ok {
		// Prevent unbounded bucket growth under random-IP floods.
		if len(g.buckets) > 50000 {
			for k := range g.buckets {
				delete(g.buckets, k)
				if len(g.buckets) <= 40000 {
					break
				}
			}
		}
		b = &ipBucket{
			tokens:     initialTokens,
			lastRefill: now,
			lastSeen:   now,
		}
		g.buckets[ipStr] = b
	}
	g.bucketsMu.Unlock()
	return b
}

// ValidateIPOrCIDR checks that a user-supplied target is a valid IP address or CIDR prefix.
func ValidateIPOrCIDR(target string) error {
	target = strings.TrimSpace(target)
	if _, err := netip.ParsePrefix(target); err == nil {
		return nil
	}
	if _, err := netip.ParseAddr(target); err == nil {
		return nil
	}
	return fmt.Errorf("invalid IP address or CIDR %q", target)
}

func parsePrefixes(list []string) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(list))
	for _, s := range list {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		if p, err := netip.ParsePrefix(s); err == nil {
			out = append(out, p.Masked())
		} else if a, err := netip.ParseAddr(s); err == nil {
			a = a.Unmap()
			out = append(out, netip.PrefixFrom(a, a.BitLen()))
		}
	}
	return out
}

func isInPrefixes(addr netip.Addr, prefixes []netip.Prefix) bool {
	for _, p := range prefixes {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

func extractAddr(remoteAddr string) netip.Addr {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		host = remoteAddr
	}
	a, err := netip.ParseAddr(strings.TrimSpace(host))
	if err != nil {
		return netip.Addr{}
	}
	return a
}

func pruneWindow(ts []time.Time, cutoff time.Time) []time.Time {
	idx := 0
	for idx < len(ts) && ts[idx].Before(cutoff) {
		idx++
	}
	if idx == 0 {
		return ts
	}
	return append([]time.Time(nil), ts[idx:]...)
}
