// Package auth provides Argon2id password hashing, 0600 auth file persistence,
// and HMAC-SHA256 signed session cookies for the Server Monitoring control plane API.
package auth

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/argon2"
)

const (
	// CookieName is the HTTP cookie holding the signed session token.
	CookieName = "sm_session"

	argonTime    uint32 = 3
	argonMemory  uint32 = 64 * 1024
	argonThreads uint8  = 2
	argonKeyLen  uint32 = 32
	saltLen             = 16
	secretLen           = 32
)

// Config is persisted in auth.json with 0600 permissions.
type Config struct {
	PasswordHash  string `json:"password_hash"`
	SessionSecret string `json:"session_secret"`
	UpdatedAt     string `json:"updated_at"`
}

// HashPassword hashes plaintext using Argon2id and returns a PHC-style encoded string.
func HashPassword(password string) (string, error) {
	if password == "" {
		return "", errors.New("password must not be empty")
	}
	salt := make([]byte, saltLen)
	if _, err := rand.Read(salt); err != nil {
		return "", fmt.Errorf("generate salt: %w", err)
	}
	sum := argon2.IDKey([]byte(password), salt, argonTime, argonMemory, argonThreads, argonKeyLen)
	b64Salt := base64.RawStdEncoding.EncodeToString(salt)
	b64Sum := base64.RawStdEncoding.EncodeToString(sum)
	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s",
		argon2.Version, argonMemory, argonTime, argonThreads, b64Salt, b64Sum), nil
}

// VerifyPassword compares a plaintext password against an Argon2id encoded hash in constant time.
func VerifyPassword(password, encodedHash string) (bool, error) {
	parts := strings.Split(encodedHash, "$")
	if len(parts) != 6 || parts[1] != "argon2id" {
		return false, errors.New("invalid argon2id hash format")
	}
	var memory, iterations uint32
	var threads uint8
	if _, err := fmt.Sscanf(parts[3], "m=%d,t=%d,p=%d", &memory, &iterations, &threads); err != nil {
		return false, fmt.Errorf("parse argon2id params: %w", err)
	}
	salt, err := base64.RawStdEncoding.DecodeString(parts[4])
	if err != nil {
		return false, fmt.Errorf("decode argon2id salt: %w", err)
	}
	expected, err := base64.RawStdEncoding.DecodeString(parts[5])
	if err != nil {
		return false, fmt.Errorf("decode argon2id hash: %w", err)
	}
	if len(expected) == 0 {
		return false, errors.New("empty argon2id hash")
	}
	actual := argon2.IDKey([]byte(password), salt, iterations, memory, threads, uint32(len(expected)))
	return subtle.ConstantTimeCompare(actual, expected) == 1, nil
}

// SavePassword hashes password, generates (or preserves) a 32-byte random session signing
// secret, and writes auth.json atomically with 0600 permissions.
func SavePassword(path, password string) error {
	if strings.TrimSpace(path) == "" {
		return errors.New("auth file path must not be empty")
	}
	hash, err := HashPassword(password)
	if err != nil {
		return err
	}

	var secret string
	if existing, err := LoadConfig(path); err == nil && existing.SessionSecret != "" {
		secret = existing.SessionSecret
	} else {
		raw := make([]byte, secretLen)
		if _, err := rand.Read(raw); err != nil {
			return fmt.Errorf("generate session secret: %w", err)
		}
		secret = base64.RawStdEncoding.EncodeToString(raw)
	}

	cfg := Config{
		PasswordHash:  hash,
		SessionSecret: secret,
		UpdatedAt:     time.Now().UTC().Format(time.RFC3339),
	}
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal auth config: %w", err)
	}
	data = append(data, '\n')

	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create auth directory %q: %w", dir, err)
	}

	tmpPath := path + ".tmp"
	if err := os.WriteFile(tmpPath, data, 0o600); err != nil {
		return fmt.Errorf("write temp auth file: %w", err)
	}
	if err := os.Chmod(tmpPath, 0o600); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("chmod temp auth file: %w", err)
	}
	if err := os.Rename(tmpPath, path); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("install auth file %q: %w", path, err)
	}
	return nil
}

// LoadConfig loads and validates auth.json from path.
func LoadConfig(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read auth file %q: %w", path, err)
	}
	var cfg Config
	if err := json.Unmarshal(data, &cfg); err != nil {
		return nil, fmt.Errorf("parse auth file %q: %w", path, err)
	}
	if cfg.PasswordHash == "" || cfg.SessionSecret == "" {
		return nil, fmt.Errorf("auth file %q missing password_hash or session_secret", path)
	}
	return &cfg, nil
}

// Manager issues and verifies HMAC-SHA256 signed session cookies.
type Manager struct {
	passwordHash string
	secret       []byte
	ttl          time.Duration
	secureCookie bool
	now          func() time.Time
}

// NewManager creates a Manager from a loaded Config.
func NewManager(cfg *Config, ttl time.Duration, secureCookie bool) (*Manager, error) {
	if cfg == nil {
		return nil, errors.New("auth config is required")
	}
	secret, err := base64.RawStdEncoding.DecodeString(cfg.SessionSecret)
	if err != nil || len(secret) < secretLen {
		return nil, errors.New("invalid session_secret in auth config")
	}
	if ttl <= 0 {
		ttl = 24 * time.Hour
	}
	return &Manager{
		passwordHash: cfg.PasswordHash,
		secret:       secret,
		ttl:          ttl,
		secureCookie: secureCookie,
		now:          time.Now,
	}, nil
}

// CheckPassword verifies a login password against the configured Argon2id hash.
func (m *Manager) CheckPassword(password string) (bool, error) {
	return VerifyPassword(password, m.passwordHash)
}

// IssueCookie signs a new session token and writes the session cookie to w.
func (m *Manager) IssueCookie(w http.ResponseWriter) {
	expiry := m.now().Add(m.ttl).Unix()
	payload := base64.RawURLEncoding.EncodeToString([]byte(strconv.FormatInt(expiry, 10)))
	sig := m.sign(payload)
	http.SetCookie(w, &http.Cookie{
		Name:     CookieName,
		Value:    payload + "." + sig,
		Path:     "/",
		MaxAge:   int(m.ttl.Seconds()),
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
		Secure:   m.secureCookie,
	})
}

// ClearCookie removes the session cookie from the client.
func (m *Manager) ClearCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name:     CookieName,
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
		Secure:   m.secureCookie,
	})
}

// ValidateRequest reports whether r carries a valid, unexpired signed session cookie.
func (m *Manager) ValidateRequest(r *http.Request) bool {
	c, err := r.Cookie(CookieName)
	if err != nil || c.Value == "" {
		return false
	}
	payload, sigHex, ok := strings.Cut(c.Value, ".")
	if !ok || payload == "" || sigHex == "" {
		return false
	}
	expectedSig := m.sign(payload)
	if !hmac.Equal([]byte(sigHex), []byte(expectedSig)) {
		return false
	}
	rawExpiry, err := base64.RawURLEncoding.DecodeString(payload)
	if err != nil {
		return false
	}
	expiry, err := strconv.ParseInt(string(rawExpiry), 10, 64)
	if err != nil {
		return false
	}
	return m.now().Unix() < expiry
}

func (m *Manager) sign(payload string) string {
	mac := hmac.New(sha256.New, m.secret)
	mac.Write([]byte(payload))
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}
