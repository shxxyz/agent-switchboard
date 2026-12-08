package security

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/shxxyz/agent-switchboard/internal/store"
)

const (
	AdminCookieName = "sb_admin_session"
	sessionTTL      = 24 * time.Hour

	// Local admin login throttling. Deliberately independent from the public IP blacklist:
	// a typo on the local console must never blacklist the operator's public address.
	loginWindow      = 15 * time.Minute
	loginMaxFailures = 5
	loginLockout     = 5 * time.Minute
)

type adminSession struct {
	expiresAt time.Time
}

type loginState struct {
	failures  []time.Time
	lockedTil time.Time
}

// AdminAuth manages WebUI password authentication, sessions and local login throttling.
type AdminAuth struct {
	st       *store.Store
	mu       sync.RWMutex
	sessions map[string]adminSession
	logins   map[string]*loginState
}

// NewAdminAuth initialises admin authentication.
// If envPassword is set it becomes the active password; otherwise an existing hash is reused,
// and on very first boot a random password is generated and returned for one-time display.
func NewAdminAuth(st *store.Store, envPassword string) (auth *AdminAuth, generatedPassword string, err error) {
	auth = &AdminAuth{
		st:       st,
		sessions: make(map[string]adminSession),
		logins:   make(map[string]*loginState),
	}

	envPassword = strings.TrimSpace(envPassword)
	if envPassword != "" {
		hash, salt := hashPassword(envPassword, "")
		if err := st.SetAdminPasswordHash(hash, salt); err != nil {
			return nil, "", err
		}
		return auth, "", nil
	}

	existingHash, _ := st.GetAdminPasswordHash()
	if existingHash != "" {
		return auth, "", nil
	}

	generatedPassword = store.RandomToken("sb_adm_", 16)
	hash, salt := hashPassword(generatedPassword, "")
	if err := st.SetAdminPasswordHash(hash, salt); err != nil {
		return nil, "", err
	}
	return auth, generatedPassword, nil
}

// VerifyPassword verifies a plaintext admin password in constant time.
func (a *AdminAuth) VerifyPassword(password string) bool {
	storedHash, salt := a.st.GetAdminPasswordHash()
	if storedHash == "" || password == "" {
		return false
	}
	candidate, _ := hashPassword(password, salt)
	return subtle.ConstantTimeCompare([]byte(candidate), []byte(storedHash)) == 1
}

// AllowLogin reports whether ip may attempt a login now; when blocked it returns Retry-After seconds.
func (a *AdminAuth) AllowLogin(ip string) (bool, int) {
	a.mu.RLock()
	defer a.mu.RUnlock()
	st := a.logins[ip]
	if st == nil {
		return true, 0
	}
	now := time.Now().UTC()
	if now.Before(st.lockedTil) {
		return false, int(st.lockedTil.Sub(now).Seconds()) + 1
	}
	return true, 0
}

// RecordLoginFailure records a failed attempt and locks the IP once the threshold is reached.
func (a *AdminAuth) RecordLoginFailure(ip string) {
	now := time.Now().UTC()
	a.mu.Lock()
	defer a.mu.Unlock()
	st := a.logins[ip]
	if st == nil {
		st = &loginState{}
		a.logins[ip] = st
	}
	kept := st.failures[:0]
	for _, t := range st.failures {
		if now.Sub(t) < loginWindow {
			kept = append(kept, t)
		}
	}
	st.failures = append(kept, now)
	if len(st.failures) >= loginMaxFailures {
		st.lockedTil = now.Add(loginLockout)
		st.failures = nil
		a.st.RecordAudit("admin_login_locked", ip, "admin", "Local WebUI login locked after repeated failures")
	}
}

// ResetLoginFailures clears the counter after a successful login.
func (a *AdminAuth) ResetLoginFailures(ip string) {
	a.mu.Lock()
	delete(a.logins, ip)
	a.mu.Unlock()
}

// CreateSession issues a new HttpOnly session token.
func (a *AdminAuth) CreateSession() (string, time.Time) {
	token := store.RandomToken("sess_", 24)
	exp := time.Now().UTC().Add(sessionTTL)
	a.mu.Lock()
	a.sessions[token] = adminSession{expiresAt: exp}
	a.mu.Unlock()
	return token, exp
}

// RevokeSession removes an active session token.
func (a *AdminAuth) RevokeSession(token string) {
	if token == "" {
		return
	}
	a.mu.Lock()
	delete(a.sessions, token)
	a.mu.Unlock()
}

// IsAuthenticated checks the session cookie or Authorization: Bearer <admin-password>.
func (a *AdminAuth) IsAuthenticated(r *http.Request) bool {
	if cookie, err := r.Cookie(AdminCookieName); err == nil && cookie.Value != "" {
		a.mu.RLock()
		sess, ok := a.sessions[cookie.Value]
		a.mu.RUnlock()
		if ok && time.Now().UTC().Before(sess.expiresAt) {
			return true
		}
		if ok {
			a.RevokeSession(cookie.Value)
		}
	}
	if bearer := ExtractBearerToken(r); bearer != "" && a.VerifyPassword(bearer) {
		return true
	}
	return false
}

// ExtractBearerToken reads the token from Authorization, X-Switchboard-Token, or ?token=.
func ExtractBearerToken(r *http.Request) string {
	if h := strings.TrimSpace(r.Header.Get("Authorization")); h != "" {
		if len(h) > 7 && strings.EqualFold(h[:7], "Bearer ") {
			return strings.TrimSpace(h[7:])
		}
	}
	if h := strings.TrimSpace(r.Header.Get("X-Switchboard-Token")); h != "" {
		return h
	}
	if q := strings.TrimSpace(r.URL.Query().Get("token")); q != "" {
		return q
	}
	return ""
}

func hashPassword(password, salt string) (hashHex string, saltHex string) {
	if salt == "" {
		b := make([]byte, 16)
		_, _ = rand.Read(b)
		salt = hex.EncodeToString(b)
	}
	cur := sha256.Sum256([]byte(salt + ":" + password))
	for i := 0; i < 65536; i++ {
		cur = sha256.Sum256(append(cur[:], salt...))
	}
	return hex.EncodeToString(cur[:]), salt
}
