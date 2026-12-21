package loader

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"server-monitoring/setup/detector"
	"server-monitoring/setup/logging"
)

func buildTestTarGz(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	gzw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gzw)
	for name, body := range files {
		if err := tw.WriteHeader(&tar.Header{
			Name: name,
			Mode: 0o755,
			Size: int64(len(body)),
		}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write([]byte(body)); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gzw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestParseSHA256SumsAndVerify(t *testing.T) {
	dir := t.TempDir()
	sampleFile := filepath.Join(dir, "node_exporter-1.13.1.linux-amd64.tar.gz")
	payload := []byte("sample-archive-content")
	if err := os.WriteFile(sampleFile, payload, 0o644); err != nil {
		t.Fatal(err)
	}
	sumBytes := sha256.Sum256(payload)
	sumHex := hex.EncodeToString(sumBytes[:])

	sumsText := sumHex + "  node_exporter-1.13.1.linux-amd64.tar.gz\n" +
		strings.Repeat("a", 64) + "  node_exporter-1.13.1.linux-arm64.tar.gz\n"

	parsed, err := ParseSHA256Sums(sumsText)
	if err != nil {
		t.Fatalf("ParseSHA256Sums failed: %v", err)
	}
	if parsed["node_exporter-1.13.1.linux-amd64.tar.gz"] != sumHex {
		t.Fatalf("unexpected parsed checksum: %v", parsed)
	}

	got, err := VerifyFileSHA256(sampleFile, sumHex)
	if err != nil || got != sumHex {
		t.Fatalf("VerifyFileSHA256 failed: got=%s err=%v", got, err)
	}

	if _, err := VerifyFileSHA256(sampleFile, strings.Repeat("0", 64)); err == nil {
		t.Fatal("expected checksum mismatch error, got nil")
	}
}

func TestInstallBinaryArchiveChecksumMismatchAndSuccess(t *testing.T) {
	archiveBytes := buildTestTarGz(t, map[string]string{
		"process-exporter-0.8.7.linux-amd64/process-exporter": "#!/bin/sh\necho process-exporter 0.8.7\n",
	})
	sumBytes := sha256.Sum256(archiveBytes)
	validSHA := hex.EncodeToString(sumBytes[:])
	badSHA := strings.Repeat("f", 64)

	serveBad := true
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/checksums.txt":
			sha := validSHA
			if serveBad {
				sha = badSHA
			}
			_, _ = fmt.Fprintf(w, "%s  process-exporter-0.8.7.linux-amd64.tar.gz\n", sha)
		case "/process-exporter-0.8.7.linux-amd64.tar.gz":
			_, _ = w.Write(archiveBytes)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	tmp := t.TempDir()
	opts := DefaultInstallOptions()
	opts.Paths = Paths{
		AppDir:     filepath.Join(tmp, "opt"),
		ConfigDir:  filepath.Join(tmp, "etc"),
		DataDir:    filepath.Join(tmp, "var/lib"),
		LogDir:     filepath.Join(tmp, "var/log"),
		SystemdDir: filepath.Join(tmp, "systemd"),
	}
	opts.HTTPClient = srv.Client()
	_ = EnsureBaseDirectories(opts.Paths, nil)

	rel := Versions.ProcessExporter
	rel.UpstreamSource = srv.URL
	rel.ChecksumsURL = srv.URL + "/checksums.txt"

	var logBuf bytes.Buffer
	logger, _ := logging.New("", &logBuf)

	if err := InstallBinaryArchive(context.Background(), "process_exporter", rel, "process-exporter", "amd64", []string{"process-exporter"}, opts, logger); err == nil {
		t.Fatal("expected checksum mismatch error, got nil")
	}
	binPath := filepath.Join(opts.Paths.BinDir(), "process-exporter")
	if _, err := os.Stat(binPath); !os.IsNotExist(err) {
		t.Fatalf("binary %s should not exist after checksum failure", binPath)
	}

	serveBad = false
	if err := InstallBinaryArchive(context.Background(), "process_exporter", rel, "process-exporter", "amd64", []string{"process-exporter"}, opts, logger); err != nil {
		t.Fatalf("expected successful install on valid checksum, got: %v", err)
	}
	if _, err := os.Stat(binPath); err != nil {
		t.Fatalf("expected installed binary at %s: %v", binPath, err)
	}
}

func TestExtractBinariesFromTarGz(t *testing.T) {
	dir := t.TempDir()
	archivePath := filepath.Join(dir, "test.tar.gz")
	data := buildTestTarGz(t, map[string]string{
		"prometheus-3.13.6.linux-amd64/prometheus": "#!/bin/sh\necho ok\n",
	})
	if err := os.WriteFile(archivePath, data, 0o644); err != nil {
		t.Fatal(err)
	}

	destDir := filepath.Join(dir, "bin")
	if err := os.MkdirAll(destDir, 0o755); err != nil {
		t.Fatal(err)
	}

	if err := ExtractBinariesFromTarGz(archivePath, destDir, []string{"prometheus"}, nil); err != nil {
		t.Fatalf("ExtractBinariesFromTarGz failed: %v", err)
	}

	out, err := os.ReadFile(filepath.Join(destDir, "prometheus"))
	if err != nil {
		t.Fatalf("extracted file missing: %v", err)
	}
	if !strings.Contains(string(out), "echo ok") {
		t.Fatalf("extracted content mismatch: %q", string(out))
	}
}

func TestWriteManagedFilePreservesUserConfig(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "prometheus.yml")
	userContent := "global:\n  scrape_interval: 30s\n"
	if err := os.WriteFile(cfgPath, []byte(userContent), 0o644); err != nil {
		t.Fatal(err)
	}

	var logBuf bytes.Buffer
	logger, _ := logging.New("", &logBuf)

	newContent := RenderPrometheusConfig("node-a", []ScrapeTarget{
		{JobName: "node_exporter", Exporter: "node_exporter", Targets: []string{Versions.NodeExporter.ListenAddr}},
	})

	written, _, suggested, err := WriteManagedFile(cfgPath, newContent, prometheusMarker, 0o644, false, logger)
	if err != nil {
		t.Fatalf("WriteManagedFile failed: %v", err)
	}
	if written {
		t.Fatal("expected user config not to be overwritten")
	}
	if suggested == "" {
		t.Fatal("expected suggested config path when user config preserved")
	}
	actual, _ := os.ReadFile(cfgPath)
	if string(actual) != userContent {
		t.Fatalf("user config was modified: %q", string(actual))
	}
}

func TestRenderersConfigsAndSystemdUnits(t *testing.T) {
	reqAll := PlanRequest{
		EnablePrometheus:      true,
		EnableNodeExporter:    true,
		EnableCadvisor:        true,
		EnableProcessExporter: true,
	}
	cfg := RenderPrometheusConfig("prod-web-01", BuildScrapeTargets(reqAll))
	for _, want := range []string{
		"127.0.0.1:9090",
		"127.0.0.1:9100",
		"127.0.0.1:8080",
		"127.0.0.1:9256",
		`job_name: "prometheus"`,
		`job_name: "node_exporter"`,
		`job_name: "cadvisor"`,
		`job_name: "process_exporter"`,
		`exporter: "prometheus"`,
		`host: "prod-web-01"`,
	} {
		if !strings.Contains(cfg, want) {
			t.Errorf("RenderPrometheusConfig missing %q\n%s", want, cfg)
		}
	}

	neEnv := RenderNodeExporterEnv()
	if !strings.Contains(neEnv, `NODE_EXPORTER_ARGS="--web.listen-address=127.0.0.1:9100"`) {
		t.Errorf("Node Exporter flags.env missing expected args:\n%s", neEnv)
	}
	neUnit := RenderNodeExporterUnit(DefaultPaths(), "/etc/server-monitoring/node_exporter/flags.env")
	for _, want := range []string{
		"User=node-exporter",
		"EnvironmentFile=/etc/server-monitoring/node_exporter/flags.env",
		"ExecStart=/opt/server-monitoring/bin/node_exporter $NODE_EXPORTER_ARGS",
		"StandardOutput=journal",
		"NoNewPrivileges=true",
		"ProtectSystem=strict",
		"WantedBy=multi-user.target",
	} {
		if !strings.Contains(neUnit, want) {
			t.Errorf("Node Exporter unit missing %q:\n%s", want, neUnit)
		}
	}

	peCfg := RenderProcessExporterConfig()
	if !strings.Contains(peCfg, "{{.Comm}}") {
		t.Errorf("Process Exporter config missing bounded {{.Comm}} grouping:\n%s", peCfg)
	}
	peUnit := RenderProcessExporterUnit(DefaultPaths(), "/etc/server-monitoring/process_exporter/process-exporter.yml")
	for _, want := range []string{
		"User=process-exporter",
		"--web.listen-address=127.0.0.1:9256",
		"StandardOutput=journal",
		"NoNewPrivileges=true",
	} {
		if !strings.Contains(peUnit, want) {
			t.Errorf("Process Exporter unit missing %q:\n%s", want, peUnit)
		}
	}

	sysInfo := &detector.SystemInfo{
		CgroupsVersion: "v2",
		Containers: detector.ContainerRuntimeInfo{
			DockerInstalled:     true,
			DockerDaemonRunning: true,
			DockerSocketPath:    "/var/run/docker.sock",
			DockerStorageDir:    "/var/lib/docker",
			PreferredRuntime:    "docker",
		},
		HostPaths: detector.HostPathAvailability{
			SysReadable:    true,
			VarRunReadable: true,
			DevDiskPresent: true,
			DevKmsgPresent: true,
		},
	}
	cadUnitRestricted := RenderCadvisorUnit("/usr/bin/docker", sysInfo, "docker", CadvisorProfileRestricted)
	for _, want := range []string{
		Versions.Cadvisor.ImageRef,
		"After=network-online.target docker.service " + DockerProxyServiceName + ".service",
		"BindsTo=docker.service " + DockerProxyServiceName + ".service",
		"--cap-drop ALL",
		"--security-opt no-new-privileges:true",
		"--read-only",
		"--tmpfs /tmp:rw,noexec,nosuid,size=64m",
		"--cpus 0.5 --memory 256m",
		"--network " + CadvisorInternalNetwork,
		"-docker=tcp://" + DockerProxyServiceName + ":2375",
		"--publish 127.0.0.1:8080:8080",
		"--volume /:/rootfs:ro",
		"--volume /sys:/sys:ro",
		"--volume /sys/fs/cgroup:/sys/fs/cgroup:ro",
		"--volume /var/lib/docker:/var/lib/docker:ro",
		"StandardOutput=journal",
		"WantedBy=multi-user.target",
	} {
		if !strings.Contains(cadUnitRestricted, want) {
			t.Errorf("Restricted cAdvisor unit missing %q:\n%s", want, cadUnitRestricted)
		}
	}
	for _, forbidden := range []string{"--privileged", "/dev/kmsg", "docker.sock", "/var/run:/var/run:ro"} {
		if strings.Contains(cadUnitRestricted, forbidden) {
			t.Errorf("Restricted cAdvisor unit must not contain %q:\n%s", forbidden, cadUnitRestricted)
		}
	}

	proxyUnit := RenderDockerProxyUnit("/usr/bin/docker", sysInfo, DefaultPaths())
	for _, want := range []string{
		"--network " + CadvisorInternalNetwork,
		"--cap-drop ALL",
		"--security-opt no-new-privileges:true",
		"--read-only",
		"--volume /var/run/docker.sock:/var/run/docker.sock:ro",
		"Requires=docker.service",
		"ExecStartPost=/bin/sh -c '",
		`exec "server-monitoring-docker-proxy" "/usr/local/bin/docker-proxy" --healthcheck`,
		DockerProxyImageRef,
		"BindsTo=docker.service " + DockerProxyServiceName + ".service",
	} {
		if !strings.Contains(proxyUnit, want) && !strings.Contains(cadUnitRestricted, want) {
			t.Errorf("unit missing %q", want)
		}
	}
	if strings.Contains(proxyUnit, "--publish") {
		t.Errorf("Docker proxy unit must never publish port to host:\n%s", proxyUnit)
	}

	cadUnitPriv := RenderCadvisorUnit("/usr/bin/docker", sysInfo, "docker", CadvisorProfilePrivileged)
	for _, want := range []string{
		"--privileged",
		"--device /dev/kmsg",
		"--volume /var/run/docker.sock:/var/run/docker.sock:ro",
		"--publish 127.0.0.1:8080:8080",
	} {
		if !strings.Contains(cadUnitPriv, want) {
			t.Errorf("Privileged cAdvisor unit missing %q:\n%s", want, cadUnitPriv)
		}
	}

	promUnit := RenderPrometheusUnit(DefaultPaths(), "/etc/server-monitoring/prometheus/prometheus.yml", "/var/lib/server-monitoring/prometheus")
	for _, want := range []string{
		"User=prometheus",
		"--storage.tsdb.retention.time=15d",
		"--web.listen-address=127.0.0.1:9090",
		"ReadWritePaths=/var/lib/server-monitoring/prometheus",
		"StandardOutput=journal",
	} {
		if !strings.Contains(promUnit, want) {
			t.Errorf("Prometheus unit missing %q:\n%s", want, promUnit)
		}
	}

	info := &detector.SystemInfo{InitSystem: "openrc"}
	opts := DefaultInstallOptions()
	if _, err := InstallNodeExporter(context.Background(), info, opts, nil); err == nil {
		t.Fatal("expected error for non-systemd init system")
	}
}

func TestRenderDockerProxyUnitDistrolessReadinessAndPlacement(t *testing.T) {
	sysInfo := &detector.SystemInfo{
		Containers: detector.ContainerRuntimeInfo{
			DockerSocket: detector.DockerSocketInfo{
				Path:         "/var/run/docker.sock",
				OwnerUID:     0,
				OwnerGID:     999,
				OwnerKnown:   true,
				AccessMethod: "group-gid",
			},
		},
	}
	unit := RenderDockerProxyUnit("/usr/bin/docker", sysInfo, DefaultPaths())

	var (
		section           string
		execStartLine     string
		execStartPostLine string
		unitStartLimits   int
		svcStartLimits    int
	)
	for _, line := range strings.Split(unit, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "[") && strings.HasSuffix(trimmed, "]") {
			section = trimmed
			continue
		}
		if strings.HasPrefix(trimmed, "StartLimitIntervalSec=") || strings.HasPrefix(trimmed, "StartLimitBurst=") {
			switch section {
			case "[Unit]":
				unitStartLimits++
			case "[Service]":
				svcStartLimits++
			}
		}
		if strings.HasPrefix(line, "ExecStart=") {
			execStartLine = strings.TrimPrefix(line, "ExecStart=")
		}
		if strings.HasPrefix(line, "ExecStartPost=") {
			execStartPostLine = strings.TrimPrefix(line, "ExecStartPost=")
		}
	}

	if execStartLine == "" {
		t.Fatalf("ExecStart= line not found in unit:\n%s", unit)
	}
	if execStartPostLine == "" {
		t.Fatalf("ExecStartPost= line not found in unit:\n%s", unit)
	}

	// StartLimit settings must live under [Unit], not [Service].
	if unitStartLimits != 2 || svcStartLimits != 0 {
		t.Fatalf("StartLimit placement wrong: [Unit]=%d (want 2), [Service]=%d (want 0)\n%s", unitStartLimits, svcStartLimits, unit)
	}

	// ExecStart must contain zero Docker HEALTHCHECK flags or standalone --healthcheck.
	tokens := splitSystemdArgs(t, execStartLine)
	for _, tok := range tokens {
		for _, forbidden := range []string{"--health-cmd", "--health-interval", "--health-timeout", "--health-retries", "--health-start-period", "--healthcheck"} {
			if tok == forbidden || strings.HasPrefix(tok, forbidden+"=") {
				t.Fatalf("ExecStart must not contain Docker healthcheck flag %q: %v", tok, tokens)
			}
		}
	}

	// ExecStartPost must use host-side /bin/sh -c '...' running docker exec directly (no .State.Health.Status, no shell inside container).
	if strings.Contains(execStartPostLine, ".State.Health.Status") {
		t.Fatalf("ExecStartPost must not rely on .State.Health.Status:\n%s", execStartPostLine)
	}
	prefix := "/bin/sh -c '"
	if !strings.HasPrefix(execStartPostLine, prefix) || !strings.HasSuffix(execStartPostLine, "'") {
		t.Fatalf("ExecStartPost must be single-quoted host /bin/sh command:\n%s", execStartPostLine)
	}
	script := strings.TrimSuffix(strings.TrimPrefix(execStartPostLine, prefix), "'")
	if strings.Contains(script, "'") {
		t.Fatalf("ExecStartPost script must not contain nested single quotes:\n%s", script)
	}
	if strings.Contains(script, "/bin/sh") || strings.Contains(script, "sh -c") {
		t.Fatalf("ExecStartPost must not invoke a shell inside the container:\n%s", script)
	}
	wantExec := `"/usr/bin/docker" exec "server-monitoring-docker-proxy" "/usr/local/bin/docker-proxy" --healthcheck`
	if !strings.Contains(script, wantExec) {
		t.Fatalf("ExecStartPost missing direct docker exec readiness check %s:\n%s", wantExec, script)
	}

	// Validate host script syntax with /bin/sh -n when available.
	if shPath, err := exec.LookPath("sh"); err == nil {
		if out, shErr := exec.Command(shPath, "-n", "-c", script).CombinedOutput(); shErr != nil {
			t.Fatalf("ExecStartPost script failed sh -n syntax check: %v\n%s\nscript: %s", shErr, string(out), script)
		}
	}

	// Verify all required security settings remain intact.
	for _, want := range []string{
		"--user 65532:65532",
		"--group-add 999",
		"--cap-drop ALL",
		"--security-opt no-new-privileges:true",
		"--read-only",
		"--cpus 0.1",
		"--memory 64m",
		"--volume /var/run/docker.sock:/var/run/docker.sock:ro",
		"--volume /opt/server-monitoring/bin/docker-proxy:/usr/local/bin/docker-proxy:ro",
		"--network " + CadvisorInternalNetwork,
		DockerProxyImageRef,
		"TimeoutStartSec=60",
	} {
		if !strings.Contains(unit, want) {
			t.Errorf("Docker proxy unit missing required setting %q:\n%s", want, unit)
		}
	}
	if strings.Contains(unit, "--privileged") || strings.Contains(unit, "--publish") {
		t.Errorf("Docker proxy unit must not contain --privileged or --publish:\n%s", unit)
	}

	// Verify quoting helper handles spaces, quotes, and backslashes.
	if got := quoteSystemdArg(`a "b"\c`); got != `"a \"b\"\\c"` {
		t.Errorf("quoteSystemdArg = %q, want %q", got, `"a \"b\"\\c"`)
	}
}

func splitSystemdArgs(t *testing.T, line string) []string {
	t.Helper()
	var tokens []string
	var cur strings.Builder
	inQuote := false
	escaped := false
	for i := 0; i < len(line); i++ {
		c := line[i]
		if escaped {
			cur.WriteByte(c)
			escaped = false
			continue
		}
		if c == '\\' && inQuote {
			escaped = true
			continue
		}
		if c == '"' {
			inQuote = !inQuote
			continue
		}
		if (c == ' ' || c == '\t') && !inQuote {
			if cur.Len() > 0 {
				tokens = append(tokens, cur.String())
				cur.Reset()
			}
			continue
		}
		cur.WriteByte(c)
	}
	if inQuote {
		t.Fatalf("unterminated quote in ExecStart: %s", line)
	}
	if cur.Len() > 0 {
		tokens = append(tokens, cur.String())
	}
	return tokens
}

func TestPinnedVersionsAndDirectoryPermissions(t *testing.T) {
	if Versions.NodeExporter.Version != "1.13.1" || Versions.NodeExporter.IsLTS {
		t.Fatalf("unexpected NodeExporter release metadata: %+v", Versions.NodeExporter)
	}
	if Versions.Prometheus.Version != "3.13.6" || !Versions.Prometheus.IsLTS || Versions.Prometheus.Label != "v3.13.6 LTS" {
		t.Fatalf("unexpected Prometheus release metadata: %+v", Versions.Prometheus)
	}
	if Versions.Cadvisor.Version != "0.56.2" || strings.Contains(Versions.Cadvisor.ImageRef, ":latest") || Versions.Cadvisor.ImageDigest == "" {
		t.Fatalf("unexpected cAdvisor release metadata: %+v", Versions.Cadvisor)
	}
	if Versions.ProcessExporter.Version != "0.8.7" || Versions.ProcessExporter.IsLTS {
		t.Fatalf("unexpected ProcessExporter release metadata: %+v", Versions.ProcessExporter)
	}

	tmp := t.TempDir()
	paths := Paths{
		AppDir:     filepath.Join(tmp, "opt"),
		ConfigDir:  filepath.Join(tmp, "etc"),
		DataDir:    filepath.Join(tmp, "var/lib"),
		LogDir:     filepath.Join(tmp, "var/log"),
		SystemdDir: filepath.Join(tmp, "systemd"),
	}
	specs := PlannedDirectories(paths, true, true, true, true)
	if err := EnsureDirectorySpecs(specs, false, nil); err != nil {
		t.Fatalf("EnsureDirectorySpecs failed: %v", err)
	}

	for _, spec := range specs {
		st, err := os.Stat(spec.Path)
		if err != nil {
			t.Fatalf("missing planned directory %s: %v", spec.Path, err)
		}
		if st.Mode().Perm() != spec.Mode {
			t.Errorf("directory %s mode = %04o, want %04o", spec.Path, st.Mode().Perm(), spec.Mode)
		}
		if spec.Path == filepath.Join(paths.DataDir, "prometheus") {
			if spec.Owner != Versions.Prometheus.ServiceAccount || spec.Mode != 0o750 {
				t.Errorf("prometheus data dir should be owned by prometheus:prometheus 0750, got %+v", spec)
			}
		} else if spec.Owner != RootOwner {
			t.Errorf("non-data directory %s should be root-owned, got %s", spec.Path, spec.Owner)
		}
	}
}

func TestPrecheckPortConflictsExistingAndRuntimeUnavailable(t *testing.T) {
	tmp := t.TempDir()
	procTCP := filepath.Join(tmp, "tcp")
	// 9100 = 0x238C, 8080 = 0x1F90, 9256 = 0x2428, st=0A (LISTEN)
	if err := os.WriteFile(procTCP, []byte(
		"  sl  local_address rem_address   st\n"+
			"   0: 0100007F:238C 00000000:0000 0A\n"+
			"   1: 0100007F:1F90 00000000:0000 0A\n"+
			"   2: 0100007F:2428 00000000:0000 0A\n",
	), 0o644); err != nil {
		t.Fatal(err)
	}

	paths := Paths{
		AppDir:     filepath.Join(tmp, "opt"),
		ConfigDir:  filepath.Join(tmp, "etc"),
		DataDir:    filepath.Join(tmp, "var/lib"),
		LogDir:     filepath.Join(tmp, "var/log"),
		SystemdDir: filepath.Join(tmp, "systemd"),
	}
	_ = os.MkdirAll(filepath.Join(paths.ConfigDir, "prometheus"), 0o755)
	_ = os.MkdirAll(filepath.Join(paths.DataDir, "prometheus"), 0o755)
	_ = os.MkdirAll(paths.SystemdDir, 0o755)
	_ = os.WriteFile(filepath.Join(paths.ConfigDir, "prometheus", "prometheus.yml"), []byte("global:\n  scrape_interval: 60s\n"), 0o644)
	_ = os.WriteFile(filepath.Join(paths.DataDir, "prometheus", "wal"), []byte("existing-metric-data"), 0o644)
	_ = os.WriteFile(filepath.Join(paths.SystemdDir, "prometheus.service"), []byte("[Unit]\nDescription=External\n"), 0o644)

	opts := DefaultInstallOptions()
	opts.Paths = paths
	req := PlanRequest{
		EnableNodeExporter:    true,
		EnableCadvisor:        true,
		EnableProcessExporter: true,
		EnablePrometheus:      true,
	}
	sysInfo := &detector.SystemInfo{
		OS:             "linux",
		Arch:           "amd64",
		InitSystem:     "systemd",
		CgroupsVersion: "v2",
		Containers:     detector.ContainerRuntimeInfo{Summary: "None"},
		ProcFS:         detector.ProcFSInfo{Mounted: true, HidePID: "2", Notes: "hidepid=2"},
	}
	env := precheckEnv{
		procNetTCPPaths: []string{procTCP},
		systemdDirs:     []string{paths.SystemdDir},
		dialPort:        func(port int) bool { return port == 9090 },
		isServiceActive: func(string) bool { return false },
		checkBinaryVer:  func(string, string) bool { return false },
		availBytes:      func(string) (uint64, bool) { return 10 * 1024 * 1024 * 1024, true },
		geteuid:         func() int { return 1000 },
	}

	report := runPreInstallChecksWithEnv(sysInfo, req, opts, env)
	if !report.HasBlockingConflicts() {
		t.Fatal("expected blocking conflicts to be reported")
	}

	joined := strings.Join(report.Conflicts, "\n")
	for _, want := range []string{
		"port 9100",
		"port 8080",
		"port 9256",
		"port 9090",
		"container monitoring unavailable",
		"existing unmanaged configuration",
		"prometheus.service",
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("expected conflict %q in:\n%s", want, joined)
		}
	}

	joinedWarn := strings.Join(report.Warnings, "\n")
	if !strings.Contains(joinedWarn, "Existing Prometheus metric data detected") {
		t.Errorf("expected existing metric data preservation warning, got %q", joinedWarn)
	}
}

func TestVerifyPrometheusTargetsUPAndDown(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{
			"status": "success",
			"data": {
				"activeTargets": [
					{"labels": {"job": "prometheus"}, "scrapeUrl": "http://127.0.0.1:9090/metrics", "health": "up"},
					{"labels": {"job": "node_exporter"}, "scrapeUrl": "http://127.0.0.1:9100/metrics", "health": "up"},
					{"labels": {"job": "cadvisor"}, "scrapeUrl": "http://127.0.0.1:8080/metrics", "health": "up"},
					{"labels": {"job": "process_exporter"}, "scrapeUrl": "http://127.0.0.1:9256/metrics", "health": "up"}
				]
			}
		}`))
	}))
	defer srv.Close()

	var logBuf bytes.Buffer
	logger, _ := logging.New("", &logBuf)
	jobs := []string{"prometheus", "node_exporter", "cadvisor", "process_exporter"}
	if err := VerifyPrometheusTargetsUP(context.Background(), srv.Client(), srv.URL, jobs, logger); err != nil {
		t.Fatalf("expected all targets UP, got error: %v", err)
	}
	if !strings.Contains(logBuf.String(), "[SUCCESS] [healthcheck]") {
		t.Errorf("expected [SUCCESS] log entry, got:\n%s", logBuf.String())
	}

	ok, msg := evaluateTargetsPayload([]byte(`{
		"status": "success",
		"data": {
			"activeTargets": [
				{"labels": {"job": "prometheus"}, "scrapeUrl": "http://127.0.0.1:9090/metrics", "health": "up"},
				{"labels": {"job": "node_exporter"}, "scrapeUrl": "http://127.0.0.1:9100/metrics", "health": "down", "lastError": "connection refused"}
			]
		}
	}`), []string{"prometheus", "node_exporter", "process_exporter"})
	if ok {
		t.Fatal("expected evaluateTargetsPayload to fail when a target is down/missing")
	}
	if !strings.Contains(msg, "connection refused") || !strings.Contains(msg, "process_exporter: not discovered") {
		t.Fatalf("unexpected error summary: %q", msg)
	}
}

func TestBuildAndExecutePlanDryRunAndDetectOnlyNoSideEffects(t *testing.T) {
	tmp := t.TempDir()
	info := &detector.SystemInfo{
		Hostname:       "lab-host-01",
		OS:             "linux",
		Arch:           "amd64",
		InitSystem:     "systemd",
		CgroupsVersion: "v2",
		Containers: detector.ContainerRuntimeInfo{
			DockerInstalled:     true,
			DockerDaemonRunning: true,
			DockerStorageDir:    "/var/lib/docker",
			PreferredRuntime:    "docker",
			Summary:             "Docker (running)",
		},
		HostPaths: detector.HostPathAvailability{
			SysReadable:    true,
			VarRunReadable: true,
			DevDiskPresent: true,
		},
		ProcFS: detector.ProcFSInfo{
			Mounted: true,
			Notes:   "unprivileged process-exporter limited on /proc/<pid>/io",
		},
	}
	opts := DefaultInstallOptions()
	opts.Paths = Paths{
		AppDir:     filepath.Join(tmp, "opt"),
		ConfigDir:  filepath.Join(tmp, "etc"),
		DataDir:    filepath.Join(tmp, "var/lib"),
		LogDir:     filepath.Join(tmp, "var/log"),
		SystemdDir: filepath.Join(tmp, "systemd"),
	}
	req := PlanRequest{
		EnableNodeExporter:    true,
		EnableCadvisor:        true,
		EnableProcessExporter: true,
		EnablePrometheus:      true,
		SupportedFeatures: []string{
			"CPU Monitoring", "Memory Monitoring", "Disk & Filesystem Monitoring",
			"Network Monitoring", "Container Monitoring", "Process Monitoring",
		},
	}

	cleanPrecheck := precheckEnv{
		dialPort:        func(int) bool { return false },
		isServiceActive: func(string) bool { return false },
		checkBinaryVer:  func(string, string) bool { return false },
		availBytes:      func(string) (uint64, bool) { return 10 * 1024 * 1024 * 1024, true },
		geteuid:         func() int { return 0 },
	}
	plan, err := buildInstallPlanWithPrecheckEnv(info, req, opts, cleanPrecheck)
	if err != nil {
		t.Fatalf("BuildInstallPlan failed: %v", err)
	}
	if len(plan.Components) != 5 {
		t.Fatalf("expected 5 components (Node Exporter, Docker API Proxy, cAdvisor, Process Exporter, Prometheus), got %d", len(plan.Components))
	}
	if plan.Blocked {
		t.Fatalf("expected unblocked plan, got conflicts: %v", plan.Precheck.Conflicts)
	}

	called := false
	spyRunner := planExecutor{
		geteuid:        func() int { called = true; return 0 },
		ensureUser:     func(string, *logging.Logger) error { called = true; return nil },
		ensureDirSpecs: func([]DirectorySpec, bool, *logging.Logger) error { called = true; return nil },
		attachHostLog:  func(*logging.Logger, string) error { called = true; return nil },
		installNodeExporter: func(context.Context, *detector.SystemInfo, InstallOptions, *logging.Logger) (ComponentStatus, error) {
			called = true
			return ComponentStatus{}, nil
		},
		installDockerProxy: func(context.Context, *detector.SystemInfo, InstallOptions, *logging.Logger) (ComponentStatus, error) {
			called = true
			return ComponentStatus{}, nil
		},
		installCadvisor: func(context.Context, *detector.SystemInfo, InstallOptions, *logging.Logger) (ComponentStatus, error) {
			called = true
			return ComponentStatus{}, nil
		},
		installProcessExp: func(context.Context, *detector.SystemInfo, InstallOptions, *logging.Logger) (ComponentStatus, error) {
			called = true
			return ComponentStatus{}, nil
		},
		installPrometheus: func(context.Context, *detector.SystemInfo, []ScrapeTarget, InstallOptions, *logging.Logger) (ComponentStatus, error) {
			called = true
			return ComponentStatus{}, nil
		},
	}

	var term bytes.Buffer
	logger, err := logging.New("", &term)
	if err != nil {
		t.Fatal(err)
	}

	if _, err := executePlanWithRunner(context.Background(), nil, ModeDetectOnly, opts, &term, logger, spyRunner); err != nil {
		t.Fatalf("ModeDetectOnly failed: %v", err)
	}
	if called {
		t.Fatal("ModeDetectOnly invoked host-modifying runner function")
	}

	term.Reset()
	if _, err := executePlanWithRunner(context.Background(), plan, ModeDryRun, opts, &term, logger, spyRunner); err != nil {
		t.Fatalf("ModeDryRun failed: %v", err)
	}
	if called {
		t.Fatal("ModeDryRun invoked host-modifying runner function")
	}

	output := term.String()
	for _, want := range []string{
		"DRY RUN - Planned Installation Operations",
		"Plan Status         : READY",
		"Node Exporter v1.13.1",
		"cAdvisor v0.56.2",
		"Process Exporter v0.8.7",
		"Prometheus v3.13.6 LTS",
		"127.0.0.1:9100",
		"127.0.0.1:8080",
		"127.0.0.1:9256",
		"127.0.0.1:9090",
		"server-monitoring-node-exporter.service",
		"server-monitoring-cadvisor.service",
		"server-monitoring-process-exporter.service",
		"server-monitoring-prometheus.service",
		"--storage.tsdb.retention.time=15d",
		`Would configure scrape job "prometheus" (host=lab-host-01, exporter=prometheus) -> 127.0.0.1:9090`,
		`Would configure scrape job "node_exporter" (host=lab-host-01, exporter=node_exporter) -> 127.0.0.1:9100`,
		`Would configure scrape job "cadvisor" (host=lab-host-01, exporter=cadvisor) -> 127.0.0.1:8080`,
		`Would configure scrape job "process_exporter" (host=lab-host-01, exporter=process_exporter) -> 127.0.0.1:9256`,
		"[DRY-RUN]",
		"No host modifications performed",
	} {
		if !strings.Contains(output, want) {
			t.Errorf("dry-run output missing %q", want)
		}
	}
	if strings.Contains(output, "container.env") || strings.Contains(output, "--privileged") {
		t.Errorf("dry-run output contains removed container.env or --privileged:\n%s", output)
	}

	// Verify RenderPrometheusConfig using plan.ScrapeTargets generates the exact same 4 jobs.
	renderedPromCfg := RenderPrometheusConfig(plan.HostLabel, plan.ScrapeTargets)
	for _, want := range []string{
		`job_name: "prometheus"`,
		`job_name: "node_exporter"`,
		`job_name: "cadvisor"`,
		`job_name: "process_exporter"`,
		"127.0.0.1:9090",
	} {
		if !strings.Contains(renderedPromCfg, want) {
			t.Errorf("generated prometheus.yml missing %q:\n%s", want, renderedPromCfg)
		}
	}

	// Verify ModeNormal blocks when precheck reports conflicts without touching runner.
	plan.Blocked = true
	plan.Precheck.Conflicts = []string{"port 9100 already occupied"}
	if _, err := executePlanWithRunner(context.Background(), plan, ModeNormal, opts, &term, logger, spyRunner); err == nil {
		t.Fatal("expected ModeNormal to fail when blocking conflicts exist")
	}
	if called {
		t.Fatal("ModeNormal proceeded to mutating runner despite blocking conflicts")
	}
}
