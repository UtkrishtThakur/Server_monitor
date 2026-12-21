package exporter

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	dto "github.com/prometheus/client_model/go"
	"github.com/prometheus/common/expfmt"
	"github.com/prometheus/common/model"

	"server-monitoring/port-viewer/internal/discovery"
	"server-monitoring/port-viewer/internal/process"
)

func parseMetrics(t *testing.T, body string) map[string]*dto.MetricFamily {
	t.Helper()
	parser := expfmt.NewTextParser(model.UTF8Validation)
	fams, err := parser.TextToMetricFamilies(strings.NewReader(body))
	if err != nil {
		t.Fatalf("failed to parse Prometheus exposition output: %v\nbody:\n%s", err, body)
	}
	return fams
}

func labelMap(m *dto.Metric) map[string]string {
	out := make(map[string]string, len(m.Label))
	for _, lp := range m.Label {
		out[lp.GetName()] = lp.GetValue()
	}
	return out
}

func TestMetricGenerationAndDeduplication(t *testing.T) {
	ts := time.Unix(1700000000, 0)
	nowCalls := 0
	nowFn := func() time.Time {
		nowCalls++
		if nowCalls == 1 {
			return ts
		}
		return ts.Add(250 * time.Millisecond)
	}

	dupSocket := process.AttributedSocket{
		Socket: discovery.Socket{Protocol: "tcp", Address: "0.0.0.0", Port: 443, State: "listening", Inode: 100},
		Owner:  process.Info{PID: "1204", ProcessName: "nginx", User: "www-data", Executable: "/usr/sbin/nginx"},
	}
	dupSocket2 := dupSocket
	dupSocket2.Socket.Inode = 101 // e.g. SO_REUSEPORT with identical labels
	unattributedSocket := process.AttributedSocket{
		Socket: discovery.Socket{Protocol: "udp", Address: "0.0.0.0", Port: 53, State: "bound", Inode: 200},
		Owner:  process.UnknownInfo(),
	}

	exp := New(Config{
		ScanInterval: time.Second,
		Now:          nowFn,
		ScanFunc: func(ctx context.Context) ([]process.AttributedSocket, error) {
			return []process.AttributedSocket{dupSocket, dupSocket2, unattributedSocket}, nil
		},
	})

	if !exp.RunOnce(context.Background()) {
		t.Fatal("expected RunOnce to execute")
	}

	srv := httptest.NewServer(exp.Handler())
	defer srv.Close()

	resp, err := http.Get(srv.URL + "/metrics")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("unexpected status %d", resp.StatusCode)
	}
	bodyBytes, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	fams := parseMetrics(t, string(bodyBytes))

	portFam := fams[MetricPortInfo]
	if portFam == nil || len(portFam.Metric) != 2 {
		t.Fatalf("expected 2 deduplicated %s metrics, got %+v", MetricPortInfo, portFam)
	}
	var m *dto.Metric
	for _, candidate := range portFam.Metric {
		if labelMap(candidate)["port"] == "443" {
			m = candidate
			break
		}
	}
	if m == nil {
		t.Fatalf("expected metric for port 443, got %+v", portFam.Metric)
	}
	if m.GetGauge().GetValue() != 1 {
		t.Errorf("expected gauge value 1, got %v", m.GetGauge().GetValue())
	}
	wantLabels := map[string]string{
		"protocol":     "tcp",
		"address":      "0.0.0.0",
		"port":         "443",
		"state":        "listening",
		"pid":          "1204",
		"process_name": "nginx",
		"user":         "www-data",
		"executable":   "/usr/sbin/nginx",
	}
	gotLabels := labelMap(m)
	for k, w := range wantLabels {
		if gotLabels[k] != w {
			t.Errorf("label %q = %q, want %q", k, gotLabels[k], w)
		}
	}

	if got := fams[MetricScanSuccess].Metric[0].GetGauge().GetValue(); got != 1 {
		t.Errorf("scan_success = %v, want 1", got)
	}
	if got := fams[MetricScanDurationSeconds].Metric[0].GetGauge().GetValue(); got != 0.25 {
		t.Errorf("scan_duration_seconds = %v, want 0.25", got)
	}
	wantTS := float64(ts.Add(250*time.Millisecond).UnixNano()) / 1e9
	if got := fams[MetricLastScanTimestampSeconds].Metric[0].GetGauge().GetValue(); got != wantTS {
		t.Errorf("last_scan_timestamp_seconds = %v, want %v", got, wantTS)
	}
	if got := fams[MetricUnattributedSockets].Metric[0].GetGauge().GetValue(); got != 1 {
		t.Errorf("unattributed_sockets = %v, want 1", got)
	}
}

func TestFailedScanAndStaleSnapshotHandling(t *testing.T) {
	current := time.Unix(1700001000, 0)
	nowFn := func() time.Time { return current }

	var shouldFail atomic.Bool
	exp := New(Config{
		ScanInterval: time.Second,
		Now:          nowFn,
		ScanFunc: func(ctx context.Context) ([]process.AttributedSocket, error) {
			if shouldFail.Load() {
				return nil, errors.New("proc unavailable")
			}
			return []process.AttributedSocket{
				{
					Socket: discovery.Socket{Protocol: "udp", Address: "127.0.0.1", Port: 53, State: "bound", Inode: 10},
					Owner:  process.Info{PID: "55", ProcessName: "dnsmasq", User: "root", Executable: "/usr/sbin/dnsmasq"},
				},
			}, nil
		},
	})

	srv := httptest.NewServer(exp.Handler())
	defer srv.Close()

	scrape := func() map[string]*dto.MetricFamily {
		resp, err := http.Get(srv.URL + "/metrics")
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatal(err)
		}
		return parseMetrics(t, string(b))
	}

	// Before first scan completes.
	fams := scrape()
	if got := fams[MetricScanSuccess].Metric[0].GetGauge().GetValue(); got != 0 {
		t.Errorf("initial scan_success = %v, want 0", got)
	}
	if got := fams[MetricLastScanTimestampSeconds].Metric[0].GetGauge().GetValue(); got != 0 {
		t.Errorf("initial last_scan_timestamp_seconds = %v, want 0", got)
	}
	if fams[MetricPortInfo] != nil {
		t.Errorf("expected no port_info before first scan, got %+v", fams[MetricPortInfo])
	}

	// First scan succeeds.
	firstTS := float64(current.UnixNano()) / 1e9
	exp.RunOnce(context.Background())
	fams = scrape()
	if got := fams[MetricScanSuccess].Metric[0].GetGauge().GetValue(); got != 1 {
		t.Errorf("after success scan_success = %v, want 1", got)
	}
	if got := fams[MetricLastScanTimestampSeconds].Metric[0].GetGauge().GetValue(); got != firstTS {
		t.Errorf("after success timestamp = %v, want %v", got, firstTS)
	}
	if len(fams[MetricPortInfo].Metric) != 1 {
		t.Errorf("expected 1 port metric, got %d", len(fams[MetricPortInfo].Metric))
	}

	// Subsequent scan fails: old snapshot kept, scan_success flipped to 0,
	// last_scan_timestamp_seconds NOT advanced so Prometheus sees staleness.
	current = current.Add(30 * time.Second)
	shouldFail.Store(true)
	exp.RunOnce(context.Background())
	fams = scrape()
	if got := fams[MetricScanSuccess].Metric[0].GetGauge().GetValue(); got != 0 {
		t.Errorf("after failure scan_success = %v, want 0", got)
	}
	if got := fams[MetricLastScanTimestampSeconds].Metric[0].GetGauge().GetValue(); got != firstTS {
		t.Errorf("after failure timestamp advanced to %v, want preserved %v", got, firstTS)
	}
	if fams[MetricPortInfo] == nil || len(fams[MetricPortInfo].Metric) != 1 {
		t.Errorf("expected previous snapshot to be preserved on failure, got %+v", fams[MetricPortInfo])
	}

	// Recovery updates timestamp and flips scan_success back to 1.
	current = current.Add(10 * time.Second)
	recoveryTS := float64(current.UnixNano()) / 1e9
	shouldFail.Store(false)
	exp.RunOnce(context.Background())
	fams = scrape()
	if got := fams[MetricScanSuccess].Metric[0].GetGauge().GetValue(); got != 1 {
		t.Errorf("after recovery scan_success = %v, want 1", got)
	}
	if got := fams[MetricLastScanTimestampSeconds].Metric[0].GetGauge().GetValue(); got != recoveryTS {
		t.Errorf("after recovery timestamp = %v, want %v", got, recoveryTS)
	}
}

func TestConcurrentScrapesAndNonOverlappingScans(t *testing.T) {
	var scanCalls atomic.Int32
	gate := make(chan struct{})
	started := make(chan struct{}, 1)

	exp := New(Config{
		ScanInterval: 5 * time.Millisecond,
		ScanTimeout:  time.Second,
		ScanFunc: func(ctx context.Context) ([]process.AttributedSocket, error) {
			n := scanCalls.Add(1)
			if n == 1 {
				started <- struct{}{}
				<-gate
			}
			return []process.AttributedSocket{
				{
					Socket: discovery.Socket{Protocol: "tcp", Address: "127.0.0.1", Port: 9257, State: "listening", Inode: 1},
					Owner:  process.Info{PID: "42", ProcessName: "port-viewer", User: "root", Executable: "/bin/port-viewer"},
				},
			}, nil
		},
	})

	srv := httptest.NewServer(exp.Handler())
	defer srv.Close()

	// Start a slow first scan in the background.
	scanDone := make(chan bool, 1)
	go func() {
		scanDone <- exp.RunOnce(context.Background())
	}()
	<-started

	// Overlapping RunOnce must return false without executing a second scan.
	if exp.RunOnce(context.Background()) {
		t.Fatal("expected overlapping RunOnce to be skipped")
	}

	// Concurrent HTTP scrapes must not block waiting for the in-flight scan.
	var wg sync.WaitGroup
	errs := make(chan error, 32)
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			resp, err := http.Get(srv.URL + "/metrics")
			if err != nil {
				errs <- err
				return
			}
			_, _ = io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				errs <- errors.New("unexpected metrics status")
			}
		}()
		wg.Add(1)
		go func() {
			defer wg.Done()
			resp, err := http.Get(srv.URL + "/healthz")
			if err != nil {
				errs <- err
				return
			}
			_, _ = io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				errs <- errors.New("unexpected healthz status")
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Errorf("concurrent scrape error: %v", err)
	}

	close(gate)
	if !<-scanDone {
		t.Fatal("expected first RunOnce to execute")
	}
	if got := scanCalls.Load(); got != 1 {
		t.Errorf("expected exactly 1 scan execution, got %d", got)
	}
}
