package loader

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func fastRetryPolicy() RetryPolicy {
	return RetryPolicy{
		MaxAttempts:    3,
		BaseDelay:      1 * time.Millisecond,
		MaxDelay:       5 * time.Millisecond,
		MaxRetryAfter:  50 * time.Millisecond,
		JitterFraction: 0,
	}
}

func TestHTTPGetWithRetryFirstFailThenSuccess(t *testing.T) {
	var attempts int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := atomic.AddInt32(&attempts, 1)
		if n == 1 {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()

	resp, err := HTTPGetWithRetry(context.Background(), srv.Client(), srv.URL, fastRetryPolicy(), nil)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	_ = resp.Body.Close()
	if got := atomic.LoadInt32(&attempts); got != 2 {
		t.Fatalf("attempts = %d, want 2", got)
	}
}

func TestHTTPGetWithRetryMultipleTransientThenSuccess(t *testing.T) {
	var attempts int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := atomic.AddInt32(&attempts, 1)
		if n < 3 {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()

	resp, err := HTTPGetWithRetry(context.Background(), srv.Client(), srv.URL, fastRetryPolicy(), nil)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	_ = resp.Body.Close()
	if got := atomic.LoadInt32(&attempts); got != 3 {
		t.Fatalf("attempts = %d, want 3", got)
	}
}

func TestHTTPGetWithRetryLimitReached(t *testing.T) {
	var attempts int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&attempts, 1)
		w.WriteHeader(http.StatusGatewayTimeout)
	}))
	defer srv.Close()

	_, err := HTTPGetWithRetry(context.Background(), srv.Client(), srv.URL, fastRetryPolicy(), nil)
	if err == nil {
		t.Fatal("expected error after exhausting retries")
	}
	if got := atomic.LoadInt32(&attempts); got != 3 {
		t.Fatalf("attempts = %d, want 3", got)
	}
}

func TestHTTPGetWithRetry429RetryAfter(t *testing.T) {
	var attempts int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := atomic.AddInt32(&attempts, 1)
		if n == 1 {
			w.Header().Set("Retry-After", "0")
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()

	resp, err := HTTPGetWithRetry(context.Background(), srv.Client(), srv.URL, fastRetryPolicy(), nil)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	_ = resp.Body.Close()
	if got := atomic.LoadInt32(&attempts); got != 2 {
		t.Fatalf("attempts = %d, want 2", got)
	}
}

func TestHTTPGetWithRetry503(t *testing.T) {
	var attempts int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := atomic.AddInt32(&attempts, 1)
		if n == 1 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()

	resp, err := HTTPGetWithRetry(context.Background(), srv.Client(), srv.URL, fastRetryPolicy(), nil)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	_ = resp.Body.Close()
	if got := atomic.LoadInt32(&attempts); got != 2 {
		t.Fatalf("attempts = %d, want 2", got)
	}
}

func TestHTTPGetWithRetryPermanent404NoRetry(t *testing.T) {
	for _, code := range []int{http.StatusBadRequest, http.StatusUnauthorized, http.StatusForbidden, http.StatusNotFound} {
		var attempts int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			atomic.AddInt32(&attempts, 1)
			w.WriteHeader(code)
		}))
		_, err := HTTPGetWithRetry(context.Background(), srv.Client(), srv.URL, fastRetryPolicy(), nil)
		srv.Close()
		if err == nil {
			t.Fatalf("expected error for HTTP %d", code)
		}
		if got := atomic.LoadInt32(&attempts); got != 1 {
			t.Fatalf("HTTP %d retried: attempts = %d, want 1", code, got)
		}
	}
}

func TestHTTPGetWithRetryContextCancellation(t *testing.T) {
	var attempts int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&attempts, 1)
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer srv.Close()

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := HTTPGetWithRetry(ctx, srv.Client(), srv.URL, fastRetryPolicy(), nil)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}
	if got := atomic.LoadInt32(&attempts); got != 0 {
		t.Fatalf("attempts = %d, want 0", got)
	}
}

func TestHTTPGetWithRetryTimeout(t *testing.T) {
	var attempts int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&attempts, 1)
		time.Sleep(40 * time.Millisecond)
		_, _ = w.Write([]byte("slow"))
	}))
	defer srv.Close()

	client := &http.Client{Timeout: 10 * time.Millisecond}
	_, err := HTTPGetWithRetry(context.Background(), client, srv.URL, fastRetryPolicy(), nil)
	if err == nil {
		t.Fatal("expected timeout error")
	}
	if got := atomic.LoadInt32(&attempts); got < 2 {
		t.Fatalf("expected retry on timeout, got %d attempts", got)
	}
}

func TestDownloadChecksumMismatchPreservesExistingAndCleansTemp(t *testing.T) {
	tmp := t.TempDir()
	dest := filepath.Join(tmp, "binary.tar.gz")
	original := []byte("original-working-binary")
	if err := os.WriteFile(dest, original, 0o644); err != nil {
		t.Fatalf("write original: %v", err)
	}

	// Serve corrupted stream that aborts mid-body.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", "100")
		_, _ = w.Write([]byte("partial"))
		if fl, ok := w.(http.Flusher); ok {
			fl.Flush()
		}
		hj, ok := w.(http.Hijacker)
		if ok {
			conn, _, err := hj.Hijack()
			if err == nil {
				_ = conn.Close()
			}
		}
	}))
	defer srv.Close()

	err := DownloadFileWithPolicy(context.Background(), srv.Client(), srv.URL, dest, fastRetryPolicy(), nil)
	if err == nil {
		t.Fatal("expected error for truncated download")
	}
	// Existing file preserved.
	got, _ := os.ReadFile(dest)
	if string(got) != string(original) {
		t.Fatalf("existing file altered: got %q, want %q", string(got), string(original))
	}
	// Temp file cleaned up.
	if _, statErr := os.Stat(dest + ".part"); !os.IsNotExist(statErr) {
		t.Fatalf("expected temp file %s.part to be removed", dest)
	}

	// Invalid checksum test.
	goodFile := filepath.Join(tmp, "downloaded.bin")
	_ = os.WriteFile(goodFile, []byte("bad-payload"), 0o644)
	wantHash := sha256.Sum256([]byte("good-payload"))
	if _, err := VerifyFileSHA256(goodFile, hex.EncodeToString(wantHash[:])); err == nil {
		t.Fatal("expected SHA256 mismatch error")
	}
}

func TestRedactURLForLog(t *testing.T) {
	in := "https://user:supersecret@example.com/file.tar.gz?token=abc123&arch=amd64"
	out := redactURLForLog(in)
	if strings.Contains(out, "supersecret") || strings.Contains(out, "abc123") {
		t.Fatalf("credentials leaked in redacted URL: %s", out)
	}
	if !strings.Contains(out, "arch=amd64") {
		t.Fatalf("expected non-secret query param retained: %s", out)
	}
}
