package tests

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/common/expfmt"
	"github.com/prometheus/common/model"

	"server-monitoring/port-viewer/internal/discovery"
	"server-monitoring/port-viewer/internal/exporter"
	"server-monitoring/port-viewer/internal/process"
)

func TestEndToEndFixturePipeline(t *testing.T) {
	procRoot := t.TempDir()
	netDir := filepath.Join(procRoot, "net")
	if err := os.MkdirAll(netDir, 0o755); err != nil {
		t.Fatal(err)
	}

	tcp4 := strings.Join([]string{
		"  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode",
		"   0: 00000000:01BB 00000000:0000 0A 00000000:00000000 00:00000000 00000000    33        0 4001 1 0",
		"   1: 0A00020F:9000 01010101:01BB 01 00000000:00000000 00:00000000 00000000  1000        0 4002 1 0",
	}, "\n")
	tcp6 := strings.Join([]string{
		"  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode",
		"   0: 0000000000000000FFFF00000100007F:2382 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 4003 1 0",
	}, "\n")
	udp4 := strings.Join([]string{
		"  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode",
		"   0: 00000000:0035 00000000:0000 07 00000000:00000000 00:00000000 00000000   101        0 4004 1 0",
	}, "\n")
	udp6 := strings.Join([]string{
		"  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode",
		"   0: 00000000000000000000000000000000:14E9 00000000000000000000000000000000:0000 07 00000000:00000000 00:00000000 00000000     0        0 4005 1 0",
	}, "\n")

	for name, content := range map[string]string{
		"tcp":  tcp4,
		"tcp6": tcp6,
		"udp":  udp4,
		"udp6": udp6,
	} {
		if err := os.WriteFile(filepath.Join(netDir, name), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	// PID 1204 owns TCP :443 (inode 4001)
	pidDir := filepath.Join(procRoot, "1204")
	if err := os.MkdirAll(filepath.Join(pidDir, "fd"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(pidDir, "comm"), []byte("nginx\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/usr/sbin/nginx", filepath.Join(pidDir, "exe")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(pidDir, "status"), []byte("Uid:\t33\t33\t33\t33\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("socket:[4001]", filepath.Join(pidDir, "fd", "3")); err != nil {
		t.Fatal(err)
	}

	lookup := func(uid string) (string, error) {
		if uid == "33" {
			return "www-data", nil
		}
		return "", os.ErrNotExist
	}

	exp := exporter.New(exporter.Config{
		ScanInterval: time.Second,
		ScanFunc: func(ctx context.Context) ([]process.AttributedSocket, error) {
			sockets, err := discovery.Discover(ctx, procRoot)
			if err != nil {
				return nil, err
			}
			return process.AttributeWithLookup(ctx, procRoot, sockets, lookup)
		},
	})
	exp.RunOnce(context.Background())

	srv := httptest.NewServer(exp.Handler())
	defer srv.Close()

	resp, err := http.Get(srv.URL + "/metrics")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}

	parser := expfmt.NewTextParser(model.UTF8Validation)
	fams, err := parser.TextToMetricFamilies(strings.NewReader(string(body)))
	if err != nil {
		t.Fatalf("invalid Prometheus output: %v\n%s", err, body)
	}

	// Expect 4 ports: TCP 443 (nginx), TCP ::ffff:127.0.0.1:9090 (unknown),
	// UDP 53 (unknown), UDP ::5353 (unknown). Established TCP 9000 excluded.
	portFam := fams[exporter.MetricPortInfo]
	if portFam == nil || len(portFam.Metric) != 4 {
		t.Fatalf("expected 4 port metrics, got %+v\nbody:\n%s", portFam, body)
	}
	if got := fams[exporter.MetricScanSuccess].Metric[0].GetGauge().GetValue(); got != 1 {
		t.Fatalf("expected scan_success=1, got %v", got)
	}
}
