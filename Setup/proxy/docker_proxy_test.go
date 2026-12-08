package proxy

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

func TestDockerReadOnlyProxyAllowlistAndRedaction(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1.45/containers/abc123/json":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{
				"Id":"abc123",
				"Name":"/web",
				"State":{"Running":true},
				"Config":{"Image":"nginx","Env":["DB_PASSWORD=secret"],"Cmd":["--token=xyz"],"Entrypoint":["/entry"],"Labels":{"secret":"val"}},
				"HostConfig":{"Memory":268435456,"Binds":["/host/secret:/container/secret:ro"]},
				"Mounts":[{"Source":"/host/secret","Destination":"/container/secret"}]
			}`))
		case "/v1.45/containers/json":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`[{"Id":"abc123"}]`))
		default:
			w.WriteHeader(http.StatusOK)
		}
	}))
	defer upstream.Close()

	rt := roundTripFunc(func(r *http.Request) (*http.Response, error) {
		clone := r.Clone(r.Context())
		clone.URL.Scheme = "http"
		clone.URL.Host = strings.TrimPrefix(upstream.URL, "http://")
		return http.DefaultTransport.RoundTrip(clone)
	})

	handler := NewDockerReadOnlyProxy("/var/run/docker.sock", rt)

	// 1. Write methods must be rejected.
	for _, method := range []string{http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete} {
		req := httptest.NewRequest(method, "/v1.45/containers/json", nil)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusMethodNotAllowed {
			t.Errorf("%s /containers/json = %d, want 405", method, rec.Code)
		}
	}

	// 2. Unapproved endpoints must be rejected.
	for _, p := range []string{"/v1.45/containers/abc123/exec", "/v1.45/secrets", "/v1.45/volumes", "/v1.45/images/json"} {
		req := httptest.NewRequest(http.MethodGet, p, nil)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Errorf("GET %s = %d, want 403", p, rec.Code)
		}
	}

	// 3. Traversal, encoded paths, and double slashes must be rejected.
	for _, bad := range []string{
		"/v1.45/containers/../secrets",
		"/v1.45/containers/%2e%2e/secrets",
		"/v1.45/containers/abc123%2fexec",
		"//v1.45/containers/json",
		"/v1.45/containers/abc123/json/",
	} {
		req := httptest.NewRequest(http.MethodGet, bad, nil)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusBadRequest && rec.Code != http.StatusForbidden {
			t.Errorf("GET %q = %d, want 400 or 403", bad, rec.Code)
		}
	}

	// 4. Allowed GET/HEAD endpoints succeed.
	for _, p := range []string{"/_ping", "/v1.45/version", "/v1.45/info", "/v1.45/containers/json", "/healthz"} {
		req := httptest.NewRequest(http.MethodGet, p, nil)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Errorf("GET %s = %d, want 200", p, rec.Code)
		}
	}

	// 5. Inspect response redacts Env, Cmd, Entrypoint, Labels, Binds, Mounts while preserving Id/Name/Memory.
	req := httptest.NewRequest(http.MethodGet, "/v1.45/containers/abc123/json", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET inspect = %d, want 200", rec.Code)
	}
	body := rec.Body.String()
	for _, leaked := range []string{"DB_PASSWORD=secret", "--token=xyz", "/entry", `"secret":"val"`, "/host/secret"} {
		if strings.Contains(body, leaked) {
			t.Fatalf("sensitive field %q leaked through proxy: %s", leaked, body)
		}
	}
	for _, kept := range []string{`"Id":"abc123"`, `"Name":"/web"`, `"Memory":268435456`, "REDACTED_BY_PROXY"} {
		if !strings.Contains(body, kept) {
			t.Fatalf("expected %q in inspect response: %s", kept, body)
		}
	}
}
