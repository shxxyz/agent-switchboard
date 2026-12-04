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
)

type adminSession struct {
	expiresAt time.Time
}

// AdminAuth manages WebUI admin password authentication and session cookies.
type AdminAuth struct {
	st       *store.Store
	mu       sync.RWMutex
	sessions map[string]adminSession
	apiKey   string // optional admin password / bearer token for CLI/automation
}

// NewAdminAuth initializes admin authentication.
// If envPassword is provided, it updates/sets the admin password hash.
// If neither envPassword nor a stored hash exists, it generates a random password and returns it
// as generatedPassword so main() can print it on first boot.
func NewAdminAuth(st *store.Store, envPassword string) (auth *AdminAuth, generatedPassword string, err error) {
	auth = &AdminAuth{
		st:       st,
		sessions: make(map[string]adminSession),
	}

	envPassword = strings.TrimSpace(envPassword)
	if envPassword != "" {
		hash, salt := hashPassword(envPassword, "")
		if err := st.SetAdminPasswordHash(hash, salt); err != nil {
			return nil, "", err
		}
		auth.apiKey = envPassword
		return auth, "", nil
	}

	existingHash, _ := st.GetAdminPasswordHash()
	if existingHash != "" {
		return auth, "", nil
	}

	// First boot without SWITCHBOARD_ADMIN_PASSWORD: generate strong random password.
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

// IsAuthenticated checks either the admin session cookie or Authorization: Bearer <admin-password>.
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

	if bearer := ExtractBearerToken(r); bearer != "" {
		if a.VerifyPassword(bearer) {
			return true
		}
	}
	return false
}

// ExtractBearerToken checks Authorization: Bearer, X-Switchboard-Token, and ?token=.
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
	// Iterated SHA-256 stretching (zero external deps, fast enough for single-admin login, strong against offline guessing).
	cur := sha256.Sum256([]byte(salt + ":" + password))
	for i := 0; i < 65536; i++ {
		cur = sha256.Sum256(append(cur[:], salt...))
	}
	return hex.EncodeToString(cur[:]), salt
}
