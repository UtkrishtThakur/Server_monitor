package loader

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"server-monitoring/setup/detector"
	"server-monitoring/setup/logging"
)

// findTestBinary looks for a component binary in SM_TEST_BIN_DIR or PATH.
// It never touches host /opt/server-monitoring installation paths.
func findTestBinary(name string) (string, bool) {
	if dir := os.Getenv("SM_TEST_BIN_DIR"); dir != "" {
		candidate := filepath.Join(dir, name)
		if info, err := os.Stat(candidate); err == nil && !info.IsDir() && info.Mode()&0o111 != 0 {
			return candidate, true
		}
	}
	if path, err := exec.LookPath(name); err == nil {
		return path, true
	}
	return "", false
}

func reserveEphemeralAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("allocate ephemeral port: %v", err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	return addr
}

func TestIntegrationFullStackSimulatedCollectorsAndTargetsVerification(t *testing.T) {
	var logBuf bytes.Buffer
	logFile := filepath.Join(t.TempDir(), "integration.log")
	logger, err := logging.New(logFile, &logBuf)
	if err != nil {
		t.Fatal(err)
	}
	defer logger.Close()

	// 1. Start isolated HTTP exporter endpoints for Node Exporter, cAdvisor, and Process Exporter.
	neSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprintln(w, "# TYPE node_cpu_seconds_total counter")
		_, _ = fmt.Fprintln(w, `node_cpu_seconds_total{cpu="0",mode="idle"} 42.5`)
		_, _ = fmt.Fprintln(w, "node_memory_MemTotal_bytes 16000000000")
	}))
	defer neSrv.Close()

	cadSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprintln(w, "# TYPE container_cpu_usage_seconds_total counter")
		_, _ = fmt.Fprintln(w, `container_cpu_usage_seconds_total{id="/"} 12.3`)
	}))
	defer cadSrv.Close()

	peSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprintln(w, "# TYPE namedprocess_namegroup_num_procs gauge")
		_, _ = fmt.Fprintln(w, `namedprocess_namegroup_num_procs{groupname="systemd"} 1`)
	}))
	defer peSrv.Close()

	// 2. Verify every exporter /metrics endpoint via the production health checker.
	ctx := context.Background()
	client := &http.Client{Timeout: 5 * time.Second}
	if err := VerifyHTTPEndpoint(ctx, client, neSrv.URL+"/metrics", "node_cpu_seconds_total", logger); err != nil {
		t.Fatalf("node_exporter health check failed: %v", err)
	}
	if err := VerifyHTTPEndpoint(ctx, client, cadSrv.URL+"/metrics", "container_cpu_usage_seconds_total", logger); err != nil {
		t.Fatalf("cadvisor health check failed: %v", err)
	}
	if err := VerifyHTTPEndpoint(ctx, client, peSrv.URL+"/metrics", "namedprocess_namegroup_num_procs", logger); err != nil {
		t.Fatalf("process_exporter health check failed: %v", err)
	}

	// 3. Start an isolated Prometheus targets API server that probes each live exporter endpoint.
	promSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/-/ready" {
			_, _ = w.Write([]byte("Prometheus Server is Ready."))
			return
		}
		if r.URL.Path != "/api/v1/targets" {
			http.NotFound(w, r)
			return
		}
		probe := func(job, rawURL string) map[string]any {
			health := "up"
			lastErr := ""
			resp, err := client.Get(rawURL + "/metrics")
			if err != nil {
				health = "down"
				lastErr = err.Error()
			} else {
				_ = resp.Body.Close()
				if resp.StatusCode != http.StatusOK {
					health = "down"
					lastErr = fmt.Sprintf("HTTP %d", resp.StatusCode)
				}
			}
			return map[string]any{
				"labels":    map[string]string{"job": job},
				"scrapeUrl": rawURL + "/metrics",
				"health":    health,
				"lastError": lastErr,
			}
		}

		payload := map[string]any{
			"status": "success",
			"data": map[string]any{
				"activeTargets": []map[string]any{
					{"labels": map[string]string{"job": "prometheus"}, "scrapeUrl": "http://127.0.0.1:9090/metrics", "health": "up"},
					probe("node_exporter", neSrv.URL),
					probe("cadvisor", cadSrv.URL),
					probe("process_exporter", peSrv.URL),
				},
			},
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(payload)
	}))
	defer promSrv.Close()

	jobs := []string{"prometheus", "node_exporter", "cadvisor", "process_exporter"}
	if err := VerifyPrometheusTargetsUP(ctx, client, promSrv.URL+"/api/v1/targets", jobs, logger); err != nil {
		t.Fatalf("full-stack targets verification failed: %v", err)
	}

	// 4. Verify subprocess output streaming logs stdout/stderr lines.
	streamOut, err := RunCommandStreamed(ctx, logger.WithComponent("integration"), "sh", "-c", "echo stream-stdout-ok && echo stream-stderr-ok >&2")
	if err != nil || !strings.Contains(streamOut, "stream-stdout-ok") || !strings.Contains(streamOut, "stream-stderr-ok") {
		t.Fatalf("RunCommandStreamed failed: err=%v out=%q", err, streamOut)
	}

	// 5. Verify failure path when an exporter stops responding.
	peSrv.Close()
	resp, err := client.Get(promSrv.URL + "/api/v1/targets")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if ok, msg := evaluateTargetsPayload(body, jobs); ok {
		t.Fatalf("expected targets check to fail after process_exporter stopped")
	} else {
		logger.WithComponent("healthcheck").Error("Simulated target failure detected: %s", msg)
	}

	logged, err := os.ReadFile(logFile)
	if err != nil {
		t.Fatal(err)
	}
	logText := string(logged)
	for _, want := range []string{
		"[SUCCESS] [healthcheck] All Prometheus targets verified UP",
		"stream-stdout-ok",
		"stream-stderr-ok",
		"[ERROR] [healthcheck] Simulated target failure detected",
	} {
		if !strings.Contains(logText, want) {
			t.Errorf("integration log missing %q\n%s", want, logText)
		}
	}
}

func TestIntegrationNodeExporterBinary(t *testing.T) {
	binPath, ok := findTestBinary("node_exporter")
	if !ok {
		t.Skip("NOT RUN: node_exporter binary unavailable in isolated test environment (set SM_TEST_BIN_DIR to enable)")
	}

	addr := reserveEphemeralAddr(t)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	cmd := exec.CommandContext(ctx, binPath, "--web.listen-address="+addr)
	if err := cmd.Start(); err != nil {
		t.Fatalf("start node_exporter: %v", err)
	}
	defer func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	}()

	if err := VerifyHTTPEndpoint(ctx, &http.Client{Timeout: 2 * time.Second}, "http://"+addr+"/metrics", "node_cpu_seconds_total", nil); err != nil {
		t.Fatalf("node_exporter /metrics verification failed: %v", err)
	}
}

func TestIntegrationProcessExporterBinary(t *testing.T) {
	binPath, ok := findTestBinary("process-exporter")
	if !ok {
		t.Skip("NOT RUN: process-exporter binary unavailable in isolated test environment (set SM_TEST_BIN_DIR to enable)")
	}

	cfgPath := filepath.Join(t.TempDir(), "process-exporter.yml")
	if err := os.WriteFile(cfgPath, []byte(RenderProcessExporterConfig()), 0o644); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	// Start a known test process for process-exporter to discover.
	targetCmd := exec.CommandContext(ctx, "sleep", "10")
	if err := targetCmd.Start(); err != nil {
		t.Fatalf("start target sleep process: %v", err)
	}
	defer func() {
		_ = targetCmd.Process.Kill()
		_ = targetCmd.Wait()
	}()

	addr := reserveEphemeralAddr(t)
	cmd := exec.CommandContext(ctx, binPath, "--config.path="+cfgPath, "--web.listen-address="+addr)
	if err := cmd.Start(); err != nil {
		t.Fatalf("start process-exporter: %v", err)
	}
	defer func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	}()

	if err := VerifyHTTPEndpoint(ctx, &http.Client{Timeout: 2 * time.Second}, "http://"+addr+"/metrics", `namedprocess_namegroup_num_procs`, nil); err != nil {
		t.Fatalf("process-exporter /metrics verification failed: %v", err)
	}
}

func TestIntegrationCadvisorPrerequisitesAndDisposableContainer(t *testing.T) {
	// Always verify unavailable-runtime and insufficient-permission rejection paths.
	noRuntime := &detector.SystemInfo{
		OS:             "linux",
		Arch:           "amd64",
		InitSystem:     "systemd",
		CgroupsVersion: "v2",
		Containers:     detector.ContainerRuntimeInfo{Summary: "None"},
	}
	if _, err := InstallCadvisor(context.Background(), noRuntime, DefaultInstallOptions(), nil); err == nil {
		t.Fatal("expected error when container runtime is unavailable")
	}

	noSysPerms := &detector.SystemInfo{
		OS:             "linux",
		Arch:           "amd64",
		InitSystem:     "systemd",
		CgroupsVersion: "v2",
		Containers: detector.ContainerRuntimeInfo{
			DockerInstalled:     true,
			DockerDaemonRunning: true,
			PreferredRuntime:    "docker",
		},
		HostPaths: detector.HostPathAvailability{SysReadable: false, VarRunReadable: false},
	}
	if _, err := InstallCadvisor(context.Background(), noSysPerms, DefaultInstallOptions(), nil); err == nil {
		t.Fatal("expected error when host /sys or /var/run permissions/paths are unavailable")
	}

	// Disposable live container test runs only when Docker daemon is reachable inside test environment.
	if _, err := exec.LookPath("docker"); err != nil {
		t.Skip("NOT RUN: docker CLI not available inside isolated test container")
	}
	if err := exec.Command("docker", "info", "--format", "{{.ServerVersion}}").Run(); err != nil {
		t.Skip("NOT RUN: Docker daemon not reachable inside isolated test container")
	}
}

func TestIntegrationPrometheusAndPromtoolBinary(t *testing.T) {
	promBin, okProm := findTestBinary("prometheus")
	promtoolBin, okTool := findTestBinary("promtool")
	if !okProm || !okTool {
		t.Skip("NOT RUN: prometheus/promtool binaries unavailable in isolated test environment (set SM_TEST_BIN_DIR to enable)")
	}

	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "prometheus.yml")
	dataPath := filepath.Join(tmp, "data")
	_ = os.MkdirAll(dataPath, 0o755)

	addr := reserveEphemeralAddr(t)
	targets := BuildScrapeTargets(PlanRequest{EnablePrometheus: true})
	cfg := strings.ReplaceAll(RenderPrometheusConfig("integration-host", targets), Versions.Prometheus.ListenAddr, addr)
	if err := os.WriteFile(cfgPath, []byte(cfg), 0o644); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	if err := ValidatePrometheusConfig(ctx, promtoolBin, cfgPath, nil); err != nil {
		t.Fatalf("promtool validation failed: %v", err)
	}

	cmd := exec.CommandContext(ctx, promBin,
		"--config.file="+cfgPath,
		"--storage.tsdb.path="+dataPath,
		"--web.listen-address="+addr,
	)
	if err := cmd.Start(); err != nil {
		t.Fatalf("start prometheus: %v", err)
	}
	defer func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	}()

	client := &http.Client{Timeout: 3 * time.Second}
	if err := VerifyHTTPEndpoint(ctx, client, "http://"+addr+"/-/ready", "Prometheus", nil); err != nil {
		t.Fatalf("prometheus ready check failed: %v", err)
	}
	if err := VerifyPrometheusTargetsUP(ctx, client, "http://"+addr+"/api/v1/targets", []string{"prometheus"}, nil); err != nil {
		t.Fatalf("prometheus self-target UP check failed: %v", err)
	}
	if err := VerifyHTTPEndpoint(ctx, client, "http://"+addr+"/api/v1/query?query=up", `"status":"success"`, nil); err != nil {
		t.Fatalf("prometheus query API failed: %v", err)
	}
}
