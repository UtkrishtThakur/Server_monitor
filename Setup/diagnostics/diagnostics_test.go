package diagnostics

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"server-monitoring/setup/detector"
	"server-monitoring/setup/loader"
)

func TestCollectPrometheusTargetsFullAndDropped(t *testing.T) {
	payload := `{
		"status": "success",
		"data": {
			"activeTargets": [
				{
					"labels": {"job": "node_exporter", "exporter": "node_exporter", "host": "srv-1"},
					"scrapeUrl": "http://127.0.0.1:9100/metrics",
					"health": "up",
					"lastScrape": "2026-12-19T06:00:00Z",
					"lastScrapeDuration": 0.0125,
					"scrapeInterval": "15s",
					"scrapeTimeout": "10s",
					"lastError": ""
				},
				{
					"labels": {"job": "cadvisor", "exporter": "cadvisor", "host": "srv-1"},
					"scrapeUrl": "http://127.0.0.1:8080/metrics",
					"health": "down",
					"lastError": "connection refused"
				}
			],
			"droppedTargets": [
				{
					"discoveredLabels": {"job": "unused_job"},
					"scrapeUrl": "http://127.0.0.1:9999/metrics"
				}
			]
		}
	}`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/targets" {
			t.Errorf("unexpected path %s", r.URL.Path)
		}
		_, _ = w.Write([]byte(payload))
	}))
	defer srv.Close()

	snap, err := CollectPrometheusTargets(context.Background(), srv.Client(), srv.URL)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if snap.TotalActive != 2 || snap.TotalUp != 1 || snap.TotalDown != 1 || snap.TotalDropped != 1 {
		t.Fatalf("unexpected counts: %+v", snap)
	}
	ne := snap.ActiveTargets[0]
	if ne.Job != "node_exporter" || ne.Host != "srv-1" || ne.ScrapeInterval != "15s" || ne.LastScrapeDuration != 0.0125 {
		t.Errorf("unexpected node_exporter target: %+v", ne)
	}
	cad := snap.ActiveTargets[1]
	if cad.Health != "down" || cad.LastError != "connection refused" {
		t.Errorf("unexpected cadvisor target: %+v", cad)
	}
	if snap.DroppedTargets[0].Job != "unused_job" {
		t.Errorf("unexpected dropped target: %+v", snap.DroppedTargets[0])
	}
}

func TestCollectPrometheusTargetsErrors(t *testing.T) {
	cases := []struct {
		name   string
		status int
		body   string
	}{
		{"http_500", http.StatusInternalServerError, "oops"},
		{"invalid_json", http.StatusOK, "{bad"},
		{"api_error_status", http.StatusOK, `{"status":"error","data":{}}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(tc.status)
				_, _ = w.Write([]byte(tc.body))
			}))
			defer srv.Close()
			if _, err := CollectPrometheusTargets(context.Background(), srv.Client(), srv.URL); err == nil {
				t.Fatalf("expected error for %s", tc.name)
			}
		})
	}
}

func TestQueryPrometheusAndRange(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/query":
			if r.URL.Query().Get("query") == "fail" {
				w.WriteHeader(http.StatusBadRequest)
				_, _ = w.Write([]byte(`{"status":"error","error":"parse error"}`))
				return
			}
			_, _ = w.Write([]byte(`{"status":"success","data":{"resultType":"vector","result":[]}}`))
		case "/api/v1/query_range":
			_, _ = w.Write([]byte(`{"status":"success","data":{"resultType":"matrix","result":[]}}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	if _, err := QueryPrometheus(context.Background(), srv.Client(), srv.URL, ""); err == nil {
		t.Fatal("expected error for empty query")
	}
	res, err := QueryPrometheus(context.Background(), srv.Client(), srv.URL, "up")
	if err != nil || res.Status != "success" {
		t.Fatalf("QueryPrometheus failed: res=%+v err=%v", res, err)
	}
	if _, err := QueryPrometheus(context.Background(), srv.Client(), srv.URL, "fail"); err == nil {
		t.Fatal("expected error for bad PromQL")
	}
	rres, err := QueryPrometheusRange(context.Background(), srv.Client(), srv.URL, "up", "1", "2", "15s")
	if err != nil || rres.Status != "success" {
		t.Fatalf("QueryPrometheusRange failed: res=%+v err=%v", rres, err)
	}
}

func TestReadServiceLogsSecurityAndBounds(t *testing.T) {
	// Reject invalid unit name.
	bad := ReadServiceLogs(context.Background(), "bad;rm -rf /", 10, DiagnosticsDeps{})
	if bad.Error == "" || bad.Available {
		t.Fatalf("expected invalid unit rejection, got %+v", bad)
	}

	// Secret redaction and line cap truncation.
	var gotLines int
	deps := DiagnosticsDeps{
		ReadJournal: func(_ context.Context, service string, lines int) (string, error) {
			gotLines = lines
			return "2026-12-19 info started\nAuthorization: Bearer super-secret-jwt\npassword=mysecretpass\ntoken: abc123\n", nil
		},
	}
	res := ReadServiceLogs(context.Background(), "server-monitoring-prometheus.service", 5000, deps)
	if !res.Available || !res.Truncated || gotLines != MaxLogLines {
		t.Fatalf("expected bounded truncated read (%d), got %+v", MaxLogLines, res)
	}
	joined := strings.Join(res.Lines, "\n")
	if strings.Contains(joined, "super-secret-jwt") || strings.Contains(joined, "mysecretpass") || strings.Contains(joined, "abc123") {
		t.Fatalf("secrets leaked in log output: %s", joined)
	}

	// Unavailable journalctl error.
	unavail := ReadServiceLogs(context.Background(), "server-monitoring-prometheus.service", 20, DiagnosticsDeps{
		ReadJournal: func(context.Context, string, int) (string, error) {
			return "", errors.New("journalctl not available")
		},
	})
	if unavail.Available || unavail.Error == "" {
		t.Fatalf("expected unavailable error, got %+v", unavail)
	}
}

func TestBuildDiagnosticsSnapshotSeparatesServiceAndScrapeHealth(t *testing.T) {
	promSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{
			"status":"success",
			"data":{
				"activeTargets":[
					{"labels":{"job":"node_exporter"},"scrapeUrl":"http://127.0.0.1:9100/metrics","health":"down","lastError":"timeout"}
				]
			}
		}`))
	}))
	defer promSrv.Close()

	neSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer neSrv.Close()

	info := &detector.SystemInfo{
		Hostname:       "test-host",
		OS:             "linux",
		DistroPretty:   "Ubuntu 24.04",
		Arch:           "amd64",
		CPUCores:       4,
		CPUCoresKnown:  true,
		TotalRAMBytes:  8 * 1024 * 1024 * 1024,
		TotalRAMKnown:  true,
		InitSystem:     "systemd",
		CgroupsVersion: "v2",
		Security:       detector.SecurityPolicyInfo{Summary: "SELinux=disabled, AppArmor=enabled(10 profiles)"},
	}
	comps := []loader.ComponentPlan{
		{
			Name:        loader.Versions.NodeExporter.Name,
			ServiceName: loader.Versions.NodeExporter.ServiceName + ".service",
			ListenAddr:  "127.0.0.1:9100",
			HealthURL:   neSrv.URL,
		},
		{
			Name:        loader.Versions.ProcessExporter.Name,
			ServiceName: loader.Versions.ProcessExporter.ServiceName + ".service",
			ListenAddr:  "127.0.0.1:9256",
		},
	}

	snap := BuildDiagnosticsSnapshot(context.Background(), info, promSrv.URL, comps, DiagnosticsDeps{
		HTTPClient:      promSrv.Client(),
		IsServiceActive: func(string) bool { return true },
		Now:             func() time.Time { return time.Date(2026, 12, 19, 6, 0, 0, 0, time.UTC) },
	})

	if snap.Host.Hostname != "test-host" || !snap.Host.CPUCoresKnown {
		t.Errorf("unexpected host summary: %+v", snap.Host)
	}
	if len(snap.Components) != 2 {
		t.Fatalf("expected 2 components, got %d", len(snap.Components))
	}
	ne := snap.Components[0]
	if !ne.ServiceActive || !ne.EndpointUp || ne.ScrapeHealth != "down" {
		t.Errorf("expected service active + endpoint up + scrape down to stay distinct: %+v", ne)
	}
	pe := snap.Components[1]
	if pe.ScrapeHealth != "not_discovered" {
		t.Errorf("expected process_exporter scrape health not_discovered, got %+v", pe)
	}
	// Verify JSON serialization produces clean backend payload.
	if _, err := json.Marshal(snap); err != nil {
		t.Fatalf("json.Marshal failed: %v", err)
	}
}
