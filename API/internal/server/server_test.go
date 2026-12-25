package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"server-monitoring/api/internal/auth"
	"server-monitoring/api/internal/prom"
)

func newTestServer(t *testing.T, promURL string) (*httptest.Server, string) {
	t.Helper()
	authPath := filepath.Join(t.TempDir(), "auth.json")
	if err := auth.SavePassword(authPath, "test-pass"); err != nil {
		t.Fatal(err)
	}
	cfg, err := auth.LoadConfig(authPath)
	if err != nil {
		t.Fatal(err)
	}
	mgr, err := auth.NewManager(cfg, time.Hour, false)
	if err != nil {
		t.Fatal(err)
	}
	s := New(mgr, prom.NewClient(promURL, &http.Client{Timeout: 2 * time.Second}))
	return httptest.NewServer(s.Handler()), "test-pass"
}

func loginCookie(t *testing.T, baseURL, password string) *http.Cookie {
	t.Helper()
	body, _ := json.Marshal(map[string]string{"password": password})
	resp, err := http.Post(baseURL+"/api/v1/auth/login", "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("login returned status %d, want 200", resp.StatusCode)
	}
	for _, c := range resp.Cookies() {
		if c.Name == auth.CookieName {
			return c
		}
	}
	t.Fatal("login response missing session cookie")
	return nil
}

func TestAuthAndProtectedRoutes(t *testing.T) {
	mockProm := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/targets":
			_, _ = w.Write([]byte(`{"status":"success","data":{"activeTargets":[{"labels":{"job":"node_exporter"},"scrapeUrl":"http://127.0.0.1:9100/metrics","health":"up","lastScrape":"2026-12-20T12:00:00Z","lastError":""}]}}`))
		case "/api/v1/query":
			q := r.URL.Query().Get("query")
			if q == "server_monitoring_port_info" {
				_, _ = w.Write([]byte(`{"status":"success","data":{"resultType":"vector","result":[{"metric":{"protocol":"tcp","address":"0.0.0.0","port":"443","state":"listening","pid":"1204","process_name":"nginx","user":"www-data","executable":"/usr/sbin/nginx"},"value":[1700000000,"1"]}]}}`))
				return
			}
			if q == "server_monitoring_port_viewer_unattributed_sockets" {
				_, _ = w.Write([]byte(`{"status":"success","data":{"resultType":"vector","result":[{"metric":{},"value":[1700000000,"2"]}]}}`))
				return
			}
			_, _ = w.Write([]byte(`{"status":"success","data":{"resultType":"vector","result":[{"metric":{"instance":"localhost"},"value":[1700000000,"12.5"]}]}}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer mockProm.Close()

	srv, pw := newTestServer(t, mockProm.URL)
	defer srv.Close()

	// Public health check
	healthResp, err := http.Get(srv.URL + "/api/v1/health")
	if err != nil {
		t.Fatal(err)
	}
	_ = healthResp.Body.Close()
	if healthResp.StatusCode != http.StatusOK {
		t.Fatalf("health status = %d, want 200", healthResp.StatusCode)
	}
	if healthResp.Header.Get("X-Content-Type-Options") != "nosniff" || healthResp.Header.Get("X-Frame-Options") != "DENY" {
		t.Fatalf("missing security headers: %+v", healthResp.Header)
	}

	// Unauthenticated access to protected route -> 401
	unauthResp, err := http.Get(srv.URL + "/api/v1/status")
	if err != nil {
		t.Fatal(err)
	}
	_ = unauthResp.Body.Close()
	if unauthResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauthenticated /status = %d, want 401", unauthResp.StatusCode)
	}

	cookie := loginCookie(t, srv.URL, pw)
	getWithAuth := func(path string) *http.Response {
		t.Helper()
		req, _ := http.NewRequest(http.MethodGet, srv.URL+path, nil)
		req.AddCookie(cookie)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		return resp
	}

	// /api/v1/status
	statusResp := getWithAuth("/api/v1/status")
	defer statusResp.Body.Close()
	if statusResp.StatusCode != http.StatusOK {
		t.Fatalf("/status = %d, want 200", statusResp.StatusCode)
	}
	var statusBody struct {
		Targets []prom.TargetStatus `json:"targets"`
	}
	if err := json.NewDecoder(statusResp.Body).Decode(&statusBody); err != nil {
		t.Fatal(err)
	}
	if len(statusBody.Targets) != 1 || statusBody.Targets[0].Job != "node_exporter" || statusBody.Targets[0].Health != "up" {
		t.Fatalf("unexpected status payload: %+v", statusBody)
	}

	// /api/v1/ports
	portsResp := getWithAuth("/api/v1/ports")
	defer portsResp.Body.Close()
	if portsResp.StatusCode != http.StatusOK {
		t.Fatalf("/ports = %d, want 200", portsResp.StatusCode)
	}
	var portsBody struct {
		Ports               []PortEntry `json:"ports"`
		UnattributedSockets int         `json:"unattributed_sockets"`
	}
	if err := json.NewDecoder(portsResp.Body).Decode(&portsBody); err != nil {
		t.Fatal(err)
	}
	if len(portsBody.Ports) != 1 || portsBody.Ports[0].Port != 443 || portsBody.UnattributedSockets != 2 {
		t.Fatalf("unexpected ports payload: %+v", portsBody)
	}

	// /api/v1/metrics/query valid & invalid preset
	okQuery := getWithAuth("/api/v1/metrics/query?q=cpu")
	_ = okQuery.Body.Close()
	if okQuery.StatusCode != http.StatusOK {
		t.Fatalf("/metrics/query?q=cpu = %d, want 200", okQuery.StatusCode)
	}
	badQuery := getWithAuth("/api/v1/metrics/query?q=up%7Bjob%3D%22secret%22%7D")
	_ = badQuery.Body.Close()
	if badQuery.StatusCode != http.StatusBadRequest {
		t.Fatalf("arbitrary PromQL query = %d, want 400", badQuery.StatusCode)
	}

	// /api/v1/logs/stream invalid component -> 400
	badLog := getWithAuth("/api/v1/logs/stream?component=sshd%3Brm+-rf+%2F")
	_ = badLog.Body.Close()
	if badLog.StatusCode != http.StatusBadRequest {
		t.Fatalf("invalid log component = %d, want 400", badLog.StatusCode)
	}
}

func TestPrometheusUnreachableReturns502(t *testing.T) {
	srv, pw := newTestServer(t, "http://127.0.0.1:1")
	defer srv.Close()

	cookie := loginCookie(t, srv.URL, pw)
	for _, path := range []string{"/api/v1/status", "/api/v1/ports", "/api/v1/metrics/query?q=cpu", "/api/v1/metrics/range?q=cpu&window=5m"} {
		req, _ := http.NewRequest(http.MethodGet, srv.URL+path, nil)
		req.AddCookie(cookie)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusBadGateway {
			t.Errorf("%s when Prometheus unreachable = %d, want 502", path, resp.StatusCode)
		}
	}
}

func TestMetricsRangeEndpoint(t *testing.T) {
	mockProm := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/query_range" {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write([]byte(`{"status":"success","data":{"resultType":"matrix","result":[{"metric":{"instance":"node-exporter:9100"},"values":[[1700000000,"14.2"],[1700000005,"18.7"]]}]}}`))
	}))
	defer mockProm.Close()

	srv, pw := newTestServer(t, mockProm.URL)
	defer srv.Close()

	// Unauthenticated -> 401
	unauth, err := http.Get(srv.URL + "/api/v1/metrics/range?q=cpu&window=5m")
	if err != nil {
		t.Fatal(err)
	}
	_ = unauth.Body.Close()
	if unauth.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauthenticated /metrics/range = %d, want 401", unauth.StatusCode)
	}

	cookie := loginCookie(t, srv.URL, pw)
	get := func(path string) *http.Response {
		t.Helper()
		req, _ := http.NewRequest(http.MethodGet, srv.URL+path, nil)
		req.AddCookie(cookie)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		return resp
	}

	// Valid request
	okResp := get("/api/v1/metrics/range?q=cpu&window=5m")
	defer okResp.Body.Close()
	if okResp.StatusCode != http.StatusOK {
		t.Fatalf("valid /metrics/range = %d, want 200", okResp.StatusCode)
	}
	var payload struct {
		Preset      string  `json:"preset"`
		Window      string  `json:"window"`
		StepSeconds float64 `json:"step_seconds"`
		Series      []struct {
			Label  string       `json:"label"`
			Points [][2]float64 `json:"points"`
		} `json:"series"`
	}
	if err := json.NewDecoder(okResp.Body).Decode(&payload); err != nil {
		t.Fatal(err)
	}
	if payload.Preset != "cpu" || payload.Window != "5m" || payload.StepSeconds != 5 {
		t.Fatalf("unexpected range metadata: %+v", payload)
	}
	if len(payload.Series) != 1 || len(payload.Series[0].Points) != 2 || payload.Series[0].Points[1][1] != 18.7 {
		t.Fatalf("unexpected range series: %+v", payload.Series)
	}

	// Unknown preset -> 400
	badPreset := get("/api/v1/metrics/range?q=arbitrary&window=5m")
	_ = badPreset.Body.Close()
	if badPreset.StatusCode != http.StatusBadRequest {
		t.Fatalf("unknown preset = %d, want 400", badPreset.StatusCode)
	}

	// Invalid window -> 400
	badWindow := get("/api/v1/metrics/range?q=cpu&window=99d")
	_ = badWindow.Body.Close()
	if badWindow.StatusCode != http.StatusBadRequest {
		t.Fatalf("invalid window = %d, want 400", badWindow.StatusCode)
	}
}

func TestContainersEndpoint(t *testing.T) {
	mockProm := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("query")
		switch q {
		case `container_last_seen{name!=""}`:
			_, _ = w.Write([]byte(`{"status":"success","data":{"resultType":"vector","result":[{"metric":{"name":"web","id":"/docker/abc","image":"nginx:latest"},"value":[1700000000,"1700000000"]}]}}`))
		case `rate(container_cpu_usage_seconds_total{name!=""}[1m]) * 100`:
			_, _ = w.Write([]byte(`{"status":"success","data":{"resultType":"vector","result":[{"metric":{"name":"web"},"value":[1700000000,"3.5"]}]}}`))
		case `container_memory_usage_bytes{name!=""}`:
			_, _ = w.Write([]byte(`{"status":"success","data":{"resultType":"vector","result":[{"metric":{"name":"web"},"value":[1700000000,"1048576"]}]}}`))
		case `sum by (name) (container_network_receive_bytes_total{name!=""})`:
			_, _ = w.Write([]byte(`{"status":"success","data":{"resultType":"vector","result":[{"metric":{"name":"web"},"value":[1700000000,"2048"]}]}}`))
		case `sum by (name) (container_network_transmit_bytes_total{name!=""})`:
			_, _ = w.Write([]byte(`{"status":"success","data":{"resultType":"vector","result":[{"metric":{"name":"web"},"value":[1700000000,"4096"]}]}}`))
		default:
			_, _ = w.Write([]byte(`{"status":"success","data":{"resultType":"vector","result":[]}}`))
		}
	}))
	defer mockProm.Close()

	srv, pw := newTestServer(t, mockProm.URL)
	defer srv.Close()

	// Unauthenticated -> 401
	unauth, err := http.Get(srv.URL + "/api/v1/containers")
	if err != nil {
		t.Fatal(err)
	}
	_ = unauth.Body.Close()
	if unauth.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauthenticated /containers = %d, want 401", unauth.StatusCode)
	}

	cookie := loginCookie(t, srv.URL, pw)
	req, _ := http.NewRequest(http.MethodGet, srv.URL+"/api/v1/containers", nil)
	req.AddCookie(cookie)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("/containers = %d, want 200", resp.StatusCode)
	}
	var payload struct {
		CadvisorUp bool             `json:"cadvisor_up"`
		Containers []ContainerEntry `json:"containers"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&payload); err != nil {
		t.Fatal(err)
	}
	if !payload.CadvisorUp || len(payload.Containers) != 1 || payload.Containers[0].Name != "web" || payload.Containers[0].CPUPercent != 3.5 {
		t.Fatalf("unexpected containers payload: %+v", payload)
	}

	// Prometheus unreachable -> 200 with cadvisor_up: false
	downSrv, downPW := newTestServer(t, "http://127.0.0.1:1")
	defer downSrv.Close()
	downCookie := loginCookie(t, downSrv.URL, downPW)
	downReq, _ := http.NewRequest(http.MethodGet, downSrv.URL+"/api/v1/containers", nil)
	downReq.AddCookie(downCookie)
	downResp, err := http.DefaultClient.Do(downReq)
	if err != nil {
		t.Fatal(err)
	}
	defer downResp.Body.Close()
	if downResp.StatusCode != http.StatusOK {
		t.Fatalf("down /containers = %d, want 200", downResp.StatusCode)
	}
	var downPayload struct {
		CadvisorUp bool             `json:"cadvisor_up"`
		Containers []ContainerEntry `json:"containers"`
	}
	if err := json.NewDecoder(downResp.Body).Decode(&downPayload); err != nil {
		t.Fatal(err)
	}
	if downPayload.CadvisorUp || len(downPayload.Containers) != 0 {
		t.Fatalf("expected cadvisor_up=false and empty slice, got %+v", downPayload)
	}
}

func TestFSProxyRoutes(t *testing.T) {
	mockFS := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/fs/summary":
			_, _ = w.Write([]byte(`{"generatedAt":1700000000,"totalDirs":2,"totalFiles":5}`))
		case "/api/fs/tree":
			_, _ = w.Write([]byte(`{"name":"/","path":"/","type":"dir","hasChildren":true}`))
		case "/api/fs/children":
			_, _ = w.Write([]byte(`{"path":"/opt","children":[]}`))
		case "/api/fs/rescan":
			w.WriteHeader(http.StatusAccepted)
			_, _ = w.Write([]byte(`{"status":"scan started"}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer mockFS.Close()

	authPath := filepath.Join(t.TempDir(), "auth.json")
	if err := auth.SavePassword(authPath, "test-pass"); err != nil {
		t.Fatal(err)
	}
	cfg, err := auth.LoadConfig(authPath)
	if err != nil {
		t.Fatal(err)
	}
	mgr, err := auth.NewManager(cfg, time.Hour, false)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(New(mgr, prom.NewClient("http://127.0.0.1:1", nil), mockFS.URL).Handler())
	defer srv.Close()

	// Unauthenticated -> 401
	unauth, err := http.Get(srv.URL + "/api/v1/fs/summary")
	if err != nil {
		t.Fatal(err)
	}
	_ = unauth.Body.Close()
	if unauth.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauthenticated /fs/summary = %d, want 401", unauth.StatusCode)
	}

	cookie := loginCookie(t, srv.URL, "test-pass")
	for _, tc := range []struct {
		method string
		path   string
		want   int
	}{
		{http.MethodGet, "/api/v1/fs/summary", http.StatusOK},
		{http.MethodGet, "/api/v1/fs/tree?path=/&depth=3", http.StatusOK},
		{http.MethodGet, "/api/v1/fs/children?path=/opt", http.StatusOK},
		{http.MethodPost, "/api/v1/fs/rescan", http.StatusAccepted},
	} {
		req, _ := http.NewRequest(tc.method, srv.URL+tc.path, nil)
		req.AddCookie(cookie)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != tc.want {
			t.Errorf("%s %s = %d, want %d", tc.method, tc.path, resp.StatusCode, tc.want)
		}
	}
}
