package proxy

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"path"
	"regexp"
	"strings"
	"time"
)

var (
	apiVersionPrefix = regexp.MustCompile(`^/v[0-9]+\.[0-9]+`)
	containerJSONRe  = regexp.MustCompile(`^/containers/[a-zA-Z0-9_.-]+/json$`)
)

// ValidateAndNormalizePath rejects traversal, encoded slash/dot tricks, backslashes,
// null bytes, and unnormalized paths before returning a canonical path.
func ValidateAndNormalizePath(rawPath, escapedPath string) (string, bool) {
	if rawPath == "" {
		return "", false
	}
	checkRaw := escapedPath
	if checkRaw == "" {
		checkRaw = rawPath
	}
	lowerRaw := strings.ToLower(checkRaw)
	for _, bad := range []string{"..", `\`, "\x00", "%00", "%2e", "%2f", "%5c", "//"} {
		if strings.Contains(lowerRaw, bad) || strings.Contains(rawPath, bad) {
			return "", false
		}
	}
	cleaned := path.Clean(rawPath)
	if cleaned != rawPath && !(rawPath == "/" && cleaned == "/") {
		return "", false
	}
	return cleaned, true
}

// IsAllowedEndpoint reports whether method and path are permitted by the
// read-only cAdvisor Docker API allowlist.
func IsAllowedEndpoint(method, rawPath, escapedPath string) (allowed bool, statusCode int, reason string) {
	if method != http.MethodGet && method != http.MethodHead {
		return false, http.StatusMethodNotAllowed, "write and non-GET/HEAD methods are rejected"
	}

	cleaned, ok := ValidateAndNormalizePath(rawPath, escapedPath)
	if !ok {
		return false, http.StatusBadRequest, "malformed or unnormalized request path rejected"
	}

	stripped := apiVersionPrefix.ReplaceAllString(cleaned, "")
	if stripped == "" {
		stripped = "/"
	}

	switch {
	case stripped == "/_ping", stripped == "/version", stripped == "/info", stripped == "/containers/json", stripped == "/events":
		return true, http.StatusOK, ""
	case containerJSONRe.MatchString(stripped):
		return true, http.StatusOK, ""
	default:
		return false, http.StatusForbidden, "endpoint not in cAdvisor read-only allowlist"
	}
}

// NewDockerReadOnlyProxy returns an http.Handler that proxies only allowlisted
// GET/HEAD Docker API requests over the given Unix socket or RoundTripper,
// stripping sensitive metadata from container inspect responses.
func NewDockerReadOnlyProxy(socketPath string, transport http.RoundTripper) http.Handler {
	if transport == nil {
		dialer := &net.Dialer{Timeout: 5 * time.Second}
		transport = &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return dialer.DialContext(ctx, "unix", socketPath)
			},
		}
	}
	client := &http.Client{
		Transport: transport,
		Timeout:   30 * time.Second,
	}

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/healthz" && (r.Method == http.MethodGet || r.Method == http.MethodHead) {
			w.WriteHeader(http.StatusOK)
			if r.Method == http.MethodGet {
				_, _ = w.Write([]byte("ok\n"))
			}
			return
		}

		allowed, code, reason := IsAllowedEndpoint(r.Method, r.URL.Path, r.URL.EscapedPath())
		if !allowed {
			http.Error(w, reason, code)
			return
		}

		targetURL := "http://docker" + r.URL.RequestURI()
		req, err := http.NewRequestWithContext(r.Context(), r.Method, targetURL, nil)
		if err != nil {
			http.Error(w, "invalid upstream request", http.StatusBadRequest)
			return
		}

		resp, err := client.Do(req)
		if err != nil {
			http.Error(w, "upstream docker socket unavailable", http.StatusBadGateway)
			return
		}
		defer resp.Body.Close()

		for k, vals := range resp.Header {
			if strings.EqualFold(k, "Content-Length") {
				continue
			}
			for _, v := range vals {
				w.Header().Add(k, v)
			}
		}

		body, err := io.ReadAll(io.LimitReader(resp.Body, 16*1024*1024))
		if err != nil {
			http.Error(w, "failed reading upstream response", http.StatusBadGateway)
			return
		}

		stripped := apiVersionPrefix.ReplaceAllString(r.URL.Path, "")
		if containerJSONRe.MatchString(stripped) && resp.StatusCode == http.StatusOK {
			body = redactContainerInspect(body)
		}

		w.WriteHeader(resp.StatusCode)
		if r.Method != http.MethodHead {
			_, _ = io.Copy(w, bytes.NewReader(body))
		}
	})
}

func redactContainerInspect(raw []byte) []byte {
	var obj map[string]any
	if err := json.Unmarshal(raw, &obj); err != nil {
		return raw
	}
	if cfg, ok := obj["Config"].(map[string]any); ok {
		for _, field := range []string{"Env", "Cmd", "Entrypoint"} {
			if _, exists := cfg[field]; exists {
				cfg[field] = []string{"[REDACTED_BY_PROXY]"}
			}
		}
		if _, exists := cfg["Labels"]; exists {
			cfg["Labels"] = map[string]string{"_redacted": "true"}
		}
	}
	if hc, ok := obj["HostConfig"].(map[string]any); ok {
		if _, exists := hc["Binds"]; exists {
			hc["Binds"] = []string{"[REDACTED_BY_PROXY]"}
		}
	}
	if _, exists := obj["Mounts"]; exists {
		obj["Mounts"] = []any{}
	}
	out, err := json.Marshal(obj)
	if err != nil {
		return raw
	}
	return out
}
