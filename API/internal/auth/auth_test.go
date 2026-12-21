package auth

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestHashAndVerifyPassword(t *testing.T) {
	hash, err := HashPassword("super-secret-password")
	if err != nil {
		t.Fatalf("HashPassword failed: %v", err)
	}
	ok, err := VerifyPassword("super-secret-password", hash)
	if err != nil || !ok {
		t.Fatalf("expected correct password to verify: ok=%v err=%v", ok, err)
	}
	ok, err = VerifyPassword("wrong-password", hash)
	if err != nil || ok {
		t.Fatalf("expected wrong password to fail verification: ok=%v err=%v", ok, err)
	}
	if _, err := HashPassword(""); err == nil {
		t.Fatal("expected error for empty password")
	}
}

func TestSaveLoadAuthFilePermissionsAndCookie(t *testing.T) {
	dir := t.TempDir()
	authPath := filepath.Join(dir, "auth.json")

	if err := SavePassword(authPath, "admin-pass-123"); err != nil {
		t.Fatalf("SavePassword failed: %v", err)
	}
	info, err := os.Stat(authPath)
	if err != nil {
		t.Fatalf("stat auth.json: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("auth.json mode = %o, want 0600", info.Mode().Perm())
	}

	cfg, err := LoadConfig(authPath)
	if err != nil {
		t.Fatalf("LoadConfig failed: %v", err)
	}
	mgr, err := NewManager(cfg, time.Hour, true)
	if err != nil {
		t.Fatalf("NewManager failed: %v", err)
	}

	rec := httptest.NewRecorder()
	mgr.IssueCookie(rec)
	cookies := rec.Result().Cookies()
	if len(cookies) != 1 {
		t.Fatalf("expected 1 cookie, got %d", len(cookies))
	}
	c := cookies[0]
	if !c.HttpOnly || !c.Secure || c.SameSite != http.SameSiteStrictMode {
		t.Fatalf("unexpected cookie attributes: HttpOnly=%v Secure=%v SameSite=%v", c.HttpOnly, c.Secure, c.SameSite)
	}

	req := httptest.NewRequest(http.MethodGet, "/api/v1/status", nil)
	req.AddCookie(c)
	if !mgr.ValidateRequest(req) {
		t.Fatal("expected valid signed cookie to pass ValidateRequest")
	}

	tampered := *c
	tampered.Value = c.Value + "x"
	reqBad := httptest.NewRequest(http.MethodGet, "/api/v1/status", nil)
	reqBad.AddCookie(&tampered)
	if mgr.ValidateRequest(reqBad) {
		t.Fatal("expected tampered cookie to fail ValidateRequest")
	}
}
