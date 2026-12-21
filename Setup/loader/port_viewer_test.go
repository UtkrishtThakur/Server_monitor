package loader

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"server-monitoring/setup/detector"
	"server-monitoring/setup/logging"
)

func testPortViewerSysInfo(hidePID string) *detector.SystemInfo {
	return &detector.SystemInfo{
		Hostname:       "test-host",
		OS:             "linux",
		Arch:           "amd64",
		InitSystem:     "systemd",
		CgroupsVersion: "v2",
		ProcFS: detector.ProcFSInfo{
			Mounted: true,
			HidePID: hidePID,
			Notes: func() string {
				if hidePID != "" && hidePID != "0" {
					return "/proc mounted with hidepid=" + hidePID
				}
				return ""
			}(),
		},
	}
}

func TestRenderPortViewerUnitSecurityAndListenAddr(t *testing.T) {
	paths := DefaultPaths()
	unit := RenderPortViewerUnit(paths, "127.0.0.1:9357")

	for _, want := range []string{
		"User=port-viewer",
		"Group=port-viewer",
		"ExecStart=/opt/server-monitoring/bin/port-viewer --listen=127.0.0.1:9357",
		"AmbientCapabilities=CAP_DAC_READ_SEARCH CAP_SYS_PTRACE",
		"CapabilityBoundingSet=CAP_DAC_READ_SEARCH CAP_SYS_PTRACE",
		"NoNewPrivileges=true",
		"ProtectSystem=strict",
		"ProtectHome=true",
		"PrivateTmp=true",
		"Restart=on-failure",
		"SyslogIdentifier=server-monitoring-port-viewer",
		"WantedBy=multi-user.target",
	} {
		if !strings.Contains(unit, want) {
			t.Errorf("RenderPortViewerUnit missing %q:\n%s", want, unit)
		}
	}
	for _, forbidden := range []string{"CAP_SYS_ADMIN", "--privileged"} {
		if strings.Contains(unit, forbidden) {
			t.Errorf("RenderPortViewerUnit must not contain %q:\n%s", forbidden, unit)
		}
	}
}

func TestBuildScrapeTargetsPortViewerConditional(t *testing.T) {
	offTargets := BuildScrapeTargets(PlanRequest{
		EnableNodeExporter: true,
		EnablePrometheus:   true,
		EnablePortViewer:   false,
	})
	for _, tgt := range offTargets {
		if tgt.JobName == "port-viewer" {
			t.Fatalf("expected no port-viewer target when disabled, got %+v", offTargets)
		}
	}

	onTargets := BuildScrapeTargets(PlanRequest{
		EnableNodeExporter: true,
		EnablePrometheus:   true,
		EnablePortViewer:   true,
	})
	var found bool
	for _, tgt := range onTargets {
		if tgt.JobName == "port-viewer" {
			found = true
			if len(tgt.Targets) != 1 || tgt.Targets[0] != "127.0.0.1:9257" {
				t.Fatalf("port-viewer target = %v, want [127.0.0.1:9257]", tgt.Targets)
			}
		}
	}
	if !found {
		t.Fatalf("expected port-viewer target when enabled, got %+v", onTargets)
	}

	// Custom port override propagates via PortPlan.BuildScrapeTargets.
	req := PlanRequest{EnablePortViewer: true, EnablePrometheus: true}
	cfg := PortConfig{PortViewerPort: 19257, BindHost: "127.0.0.1"}
	probe := PortProbe{
		CheckListening:  func(string, int) bool { return false },
		IsServiceActive: func(string) bool { return false },
	}
	pp, err := AllocatePortsWithProbe(req, cfg, probe)
	if err != nil {
		t.Fatalf("AllocatePortsWithProbe failed: %v", err)
	}
	if pp.PortViewer.AllocatedPort != 19257 {
		t.Fatalf("PortViewer.AllocatedPort = %d, want 19257", pp.PortViewer.AllocatedPort)
	}
	var foundCustom bool
	for _, tgt := range pp.BuildScrapeTargets(req) {
		if tgt.JobName == "port-viewer" && len(tgt.Targets) == 1 && tgt.Targets[0] == "127.0.0.1:19257" {
			foundCustom = true
		}
	}
	if !foundCustom {
		t.Fatalf("expected custom port-viewer target 127.0.0.1:19257, got %+v", pp.BuildScrapeTargets(req))
	}
}

func TestInstallPortViewerBinarySelectionAndCopy(t *testing.T) {
	tmp := t.TempDir()
	srcDir := filepath.Join(tmp, "src")
	if err := os.MkdirAll(srcDir, 0o755); err != nil {
		t.Fatal(err)
	}
	generic := filepath.Join(srcDir, "port-viewer")
	archMatched := filepath.Join(srcDir, "port-viewer-linux-arm64")
	if err := os.WriteFile(generic, []byte("generic-bin"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(archMatched, []byte("arm64-bin"), 0o644); err != nil {
		t.Fatal(err)
	}

	destPaths := Paths{
		AppDir: filepath.Join(tmp, "opt"),
	}
	installed, err := installPortViewerBinaryFromCandidates(destPaths, []string{archMatched, generic}, nil)
	if err != nil {
		t.Fatalf("installPortViewerBinaryFromCandidates failed: %v", err)
	}
	data, err := os.ReadFile(installed)
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != "arm64-bin" {
		t.Fatalf("expected arch-matched binary to be preferred, got %q", string(data))
	}
	info, err := os.Stat(installed)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o755 {
		t.Fatalf("installed binary mode = %o, want 0755", info.Mode().Perm())
	}

	if _, err := installPortViewerBinaryFromCandidates(destPaths, []string{filepath.Join(srcDir, "missing")}, nil); err == nil {
		t.Fatal("expected error when no prebuilt binary exists")
	}
}

func TestDryRunPlanWithPortViewerEnabledAndDisabled(t *testing.T) {
	tmp := t.TempDir()
	opts := DefaultInstallOptions()
	opts.Paths = Paths{
		AppDir:     filepath.Join(tmp, "opt"),
		ConfigDir:  filepath.Join(tmp, "etc"),
		DataDir:    filepath.Join(tmp, "var/lib"),
		LogDir:     filepath.Join(tmp, "var/log"),
		SystemdDir: filepath.Join(tmp, "systemd"),
	}
	_ = os.MkdirAll(opts.Paths.SystemdDir, 0o755)
	pEnv := precheckEnv{
		systemdDirs:     []string{opts.Paths.SystemdDir},
		dialPort:        func(int) bool { return false },
		isServiceActive: func(string) bool { return false },
		checkBinaryVer:  func(string, string) bool { return false },
		availBytes:      func(string) (uint64, bool) { return 10 * 1024 * 1024 * 1024, true },
		geteuid:         func() int { return 0 },
	}

	// Disabled: no Port Viewer component, no port-viewer scrape target.
	reqOff := PlanRequest{EnableNodeExporter: true, EnablePrometheus: true, EnablePortViewer: false}
	planOff, err := buildInstallPlanWithPrecheckEnv(testPortViewerSysInfo("0"), reqOff, opts, pEnv)
	if err != nil {
		t.Fatalf("buildInstallPlan (disabled) failed: %v", err)
	}
	for _, c := range planOff.Components {
		if c.Name == Versions.PortViewer.Name {
			t.Fatalf("Port Viewer should not be planned when disabled")
		}
	}
	for _, tgt := range planOff.ScrapeTargets {
		if tgt.JobName == "port-viewer" {
			t.Fatalf("port-viewer scrape target should not be planned when disabled")
		}
	}

	// Enabled with hidepid=2: component, unit, scrape job, dry-run output, and warning.
	reqOn := PlanRequest{
		EnableNodeExporter: true,
		EnablePortViewer:   true,
		EnablePrometheus:   true,
		SupportedFeatures:  []string{"CPU Monitoring", "Port Viewer (Active TCP/UDP ports)"},
	}
	planOn, err := buildInstallPlanWithPrecheckEnv(testPortViewerSysInfo("2"), reqOn, opts, pEnv)
	if err != nil {
		t.Fatalf("buildInstallPlan (enabled) failed: %v", err)
	}
	var pvComp *ComponentPlan
	for i := range planOn.Components {
		if planOn.Components[i].Name == Versions.PortViewer.Name {
			pvComp = &planOn.Components[i]
		}
	}
	if pvComp == nil {
		t.Fatalf("expected Port Viewer in planned components")
	}
	if pvComp.ListenAddr != "127.0.0.1:9257" || pvComp.ServiceAccount != "port-viewer" {
		t.Fatalf("unexpected Port Viewer plan fields: %+v", pvComp)
	}

	var out bytes.Buffer
	logger, _ := logging.New("", &out)
	if _, err := ExecutePlan(context.Background(), planOn, ModeDryRun, opts, &out, logger); err != nil {
		t.Fatalf("ExecutePlan dry-run failed: %v", err)
	}
	rendered := out.String()
	for _, want := range []string{
		"Port Viewer v0.1.0",
		"server-monitoring-port-viewer.service",
		"port-viewer -> 127.0.0.1:9257",
		"CAP_DAC_READ_SEARCH CAP_SYS_PTRACE",
		"hidepid=2",
		"Would install prebuilt binaries",
	} {
		if !strings.Contains(rendered, want) {
			t.Errorf("dry-run output missing %q:\n%s", want, rendered)
		}
	}
	if strings.Contains(rendered, "Would download Port Viewer") {
		t.Errorf("dry-run output should not claim to download Port Viewer:\n%s", rendered)
	}
}

func TestPortViewerRollbackOnPartialFailure(t *testing.T) {
	tmp := t.TempDir()
	opts := DefaultInstallOptions()
	opts.Paths = Paths{
		AppDir:     filepath.Join(tmp, "opt"),
		ConfigDir:  filepath.Join(tmp, "etc"),
		DataDir:    filepath.Join(tmp, "var/lib"),
		LogDir:     filepath.Join(tmp, "var/log"),
		SystemdDir: filepath.Join(tmp, "systemd"),
	}
	if err := os.MkdirAll(opts.Paths.SystemdDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(opts.Paths.BinDir(), 0o755); err != nil {
		t.Fatal(err)
	}

	req := PlanRequest{EnablePortViewer: true, EnablePrometheus: true}
	pEnv := precheckEnv{
		systemdDirs:     []string{opts.Paths.SystemdDir},
		dialPort:        func(int) bool { return false },
		isServiceActive: func(string) bool { return false },
		checkBinaryVer:  func(string, string) bool { return false },
		availBytes:      func(string) (uint64, bool) { return 10 * 1024 * 1024 * 1024, true },
		geteuid:         func() int { return 0 },
	}
	plan, err := buildInstallPlanWithPrecheckEnv(testPortViewerSysInfo("0"), req, opts, pEnv)
	if err != nil {
		t.Fatalf("buildInstallPlan failed: %v", err)
	}

	unitPath := filepath.Join(opts.Paths.SystemdDir, Versions.PortViewer.ServiceName+".service")
	binPath := filepath.Join(opts.Paths.BinDir(), "port-viewer")

	runner := planExecutor{
		geteuid:        func() int { return 0 },
		ensureUser:     func(string, *logging.Logger) error { return nil },
		ensureDirSpecs: func([]DirectorySpec, bool, *logging.Logger) error { return nil },
		attachHostLog:  func(*logging.Logger, string) error { return nil },
		installPortViewer: func(context.Context, *detector.SystemInfo, InstallOptions, string, *logging.Logger) (ComponentStatus, error) {
			// Simulate partial progress: binary and unit written before health check fails.
			_ = os.WriteFile(binPath, []byte("partial-bin"), 0o755)
			_ = os.WriteFile(unitPath, []byte("[Unit]\n"), 0o644)
			return ComponentStatus{ServiceName: Versions.PortViewer.ServiceName}, errors.New("health check timed out")
		},
		installPrometheus: func(context.Context, *detector.SystemInfo, []ScrapeTarget, InstallOptions, *logging.Logger) (ComponentStatus, error) {
			t.Fatal("Prometheus must not be installed after Port Viewer failure")
			return ComponentStatus{}, nil
		},
	}

	var logBuf bytes.Buffer
	logger, _ := logging.New("", &logBuf)
	if _, err := executePlanWithRunner(context.Background(), plan, ModeNormal, opts, &logBuf, logger, runner); err == nil {
		t.Fatal("expected error when installPortViewer fails")
	}

	// Pre-registered rollback must have removed both the partially created binary and unit file.
	if _, statErr := os.Stat(binPath); !os.IsNotExist(statErr) {
		t.Errorf("expected partial binary %s to be removed on rollback, statErr=%v", binPath, statErr)
	}
	if _, statErr := os.Stat(unitPath); !os.IsNotExist(statErr) {
		t.Errorf("expected partial unit %s to be removed on rollback, statErr=%v", unitPath, statErr)
	}
}
