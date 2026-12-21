package cli

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"server-monitoring/setup/detector"
	"server-monitoring/setup/loader"
	"server-monitoring/setup/logging"
)

func sampleSystemInfo() *detector.SystemInfo {
	return &detector.SystemInfo{
		Hostname:       "monitoring-host",
		OS:             "linux",
		DistroID:       "arch",
		DistroName:     "Arch Linux",
		DistroVersion:  "rolling",
		DistroPretty:   "Arch Linux",
		Arch:           "amd64",
		RawArch:        "x86_64",
		KernelVersion:  "6.12.1-arch1-1",
		CPUCores:       8,
		CPUCoresKnown:  true,
		TotalRAMBytes:  16 * 1024 * 1024 * 1024,
		TotalRAMKnown:  true,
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
		},
	}
}

func TestMenuMultiSelectionAndConfirmation(t *testing.T) {
	input := strings.NewReader("8\n1,2,3,5,6\n8\n1\ny\n")
	var out bytes.Buffer
	logger, err := logging.New("", &out)
	if err != nil {
		t.Fatal(err)
	}

	menu := NewMenu(input, &out, logger)
	info := sampleSystemInfo()
	menu.DisplaySystemInfo(info)

	sel, err := menu.PromptSelections(info)
	if err != nil {
		t.Fatalf("PromptSelections failed: %v", err)
	}
	if sel.Cancelled {
		t.Fatal("expected non-cancelled selection")
	}
	if !sel.CPU || !sel.Memory || !sel.Disk || sel.Network || !sel.Container || !sel.Process {
		t.Fatalf("unexpected selection state: %+v", sel)
	}

	profile, allowed, cancelled, err := menu.PromptCadvisorSecurityProfile(info, false)
	if err != nil || cancelled || !allowed || profile != loader.CadvisorProfileRestricted {
		t.Fatalf("PromptCadvisorSecurityProfile failed: profile=%v allowed=%v cancelled=%v err=%v", profile, allowed, cancelled, err)
	}
	sel.CadvisorProfile = profile
	sel.ContainerConsentGranted = allowed

	if !sel.NeedsNodeExporter() || !sel.NeedsPrometheus() || !sel.HasApprovedComponents() {
		t.Fatal("expected NeedsNodeExporter, NeedsPrometheus, and HasApprovedComponents to be true")
	}

	tmp := t.TempDir()
	opts := loader.DefaultInstallOptions()
	opts.Paths = loader.Paths{
		AppDir:     filepath.Join(tmp, "opt"),
		ConfigDir:  filepath.Join(tmp, "etc"),
		DataDir:    filepath.Join(tmp, "var/lib"),
		LogDir:     filepath.Join(tmp, "var/log"),
		SystemdDir: filepath.Join(tmp, "systemd"),
	}
	_ = os.MkdirAll(opts.Paths.SystemdDir, 0o755)
	plan, err := loader.BuildInstallPlan(info, sel.ToPlanRequest(info), opts)
	if err != nil {
		t.Fatalf("BuildInstallPlan failed: %v", err)
	}

	// Ensure selecting CPU+Memory+Disk creates only ONE Node Exporter component.
	neCount := 0
	for _, c := range plan.Components {
		if c.Name == loader.Versions.NodeExporter.Name {
			neCount++
		}
	}
	if neCount != 1 {
		t.Fatalf("expected exactly 1 Node Exporter component, got %d", neCount)
	}
	if len(plan.Components) != 5 {
		t.Fatalf("expected 5 components (Node Exporter, Docker API Proxy, cAdvisor, Process Exporter, Prometheus), got %d", len(plan.Components))
	}

	confirmed, err := menu.DisplaySummaryAndConfirm(plan)
	if err != nil {
		t.Fatalf("DisplaySummaryAndConfirm failed: %v", err)
	}
	if !confirmed {
		t.Fatal("expected installation confirmation to be true")
	}

	rendered := out.String()
	for _, want := range []string{
		"No monitoring features selected",
		"Arch Linux",
		"Node Exporter",
		"cAdvisor",
		"Process Exporter",
		"Prometheus",
	} {
		if !strings.Contains(rendered, want) {
			t.Errorf("expected output to contain %q", want)
		}
	}
}

func TestMenuUnavailableContainerBlocksNormalConfirmation(t *testing.T) {
	info := sampleSystemInfo()
	info.Containers = detector.ContainerRuntimeInfo{Summary: "None"}

	input := strings.NewReader("5 8\n1\n")
	var out bytes.Buffer
	menu := NewMenu(input, &out, nil)

	sel, err := menu.PromptSelections(info)
	if err != nil {
		t.Fatalf("PromptSelections failed: %v", err)
	}
	profile, allowed, cancelled, err := menu.PromptCadvisorSecurityProfile(info, false)
	if err != nil || cancelled || !allowed || profile != loader.CadvisorProfileRestricted {
		t.Fatalf("PromptCadvisorSecurityProfile failed: profile=%v allowed=%v cancelled=%v err=%v", profile, allowed, cancelled, err)
	}
	sel.CadvisorProfile = profile
	sel.ContainerConsentGranted = allowed
	if !strings.Contains(out.String(), "Unavailable -") {
		t.Errorf("expected unavailable container status in menu, got:\n%s", out.String())
	}

	tmp := t.TempDir()
	opts := loader.DefaultInstallOptions()
	opts.Paths = loader.Paths{
		AppDir:     filepath.Join(tmp, "opt"),
		ConfigDir:  filepath.Join(tmp, "etc"),
		DataDir:    filepath.Join(tmp, "var/lib"),
		LogDir:     filepath.Join(tmp, "var/log"),
		SystemdDir: filepath.Join(tmp, "systemd"),
	}
	_ = os.MkdirAll(opts.Paths.SystemdDir, 0o755)
	plan, err := loader.BuildInstallPlan(info, sel.ToPlanRequest(info), opts)
	if err != nil {
		t.Fatalf("BuildInstallPlan failed: %v", err)
	}
	if !plan.Blocked {
		t.Fatal("expected plan.Blocked=true when container runtime unavailable")
	}

	confirmed, err := menu.DisplaySummaryAndConfirm(plan)
	if err == nil || confirmed {
		t.Fatalf("expected error and confirmed=false for blocked plan, got confirmed=%v err=%v", confirmed, err)
	}
}

func TestMenuExitAndSelectAll(t *testing.T) {
	input := strings.NewReader("0\n")
	var out bytes.Buffer
	menu := NewMenu(input, &out, nil)
	sel, err := menu.PromptSelections(sampleSystemInfo())
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !sel.Cancelled {
		t.Fatal("expected Cancelled=true when entering 0")
	}

	inputAll := strings.NewReader("7 8\n")
	out.Reset()
	menuAll := NewMenu(inputAll, &out, nil)
	selAll, err := menuAll.PromptSelections(sampleSystemInfo())
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !selAll.CPU || !selAll.Memory || !selAll.Disk || !selAll.Network || !selAll.Container || !selAll.Process || !selAll.PortViewer {
		t.Fatalf("expected all flags true on Select All, got %+v", selAll)
	}

	inputPV := strings.NewReader("9 8\n")
	out.Reset()
	menuPV := NewMenu(inputPV, &out, nil)
	selPV, err := menuPV.PromptSelections(sampleSystemInfo())
	if err != nil {
		t.Fatalf("unexpected error toggling Port Viewer: %v", err)
	}
	if !selPV.PortViewer || !selPV.HasApprovedComponents() || !selPV.NeedsPrometheus() {
		t.Fatalf("expected PortViewer=true and approved, got %+v", selPV)
	}
	if !selPV.ToPlanRequest(sampleSystemInfo()).EnablePortViewer {
		t.Fatalf("expected EnablePortViewer=true in PlanRequest")
	}
}

func TestCadvisorConsentDenyMixedSelectionAndDryRun(t *testing.T) {
	info := sampleSystemInfo()
	info.Containers.DockerSocketPath = "/var/run/docker.sock"

	// Invalid input must re-prompt; "0" must deny cAdvisor.
	input := strings.NewReader("1 5 6 8\nmaybe\n0\n")
	var out bytes.Buffer
	logger, _ := logging.New("", &out)
	menu := NewMenu(input, &out, logger)

	sel, err := menu.PromptSelections(info)
	if err != nil {
		t.Fatalf("PromptSelections failed: %v", err)
	}
	_, allowed, cancelled, err := menu.PromptCadvisorSecurityProfile(info, true)
	if err != nil || cancelled {
		t.Fatalf("PromptCadvisorSecurityProfile failed: cancelled=%v err=%v", cancelled, err)
	}
	if allowed {
		t.Fatal("expected allowed=false when user entered 0 (deny)")
	}
	sel.ContainerConsentDenied = true

	if !sel.HasApprovedComponents() || !sel.NeedsNodeExporter() || !sel.NeedsPrometheus() {
		t.Fatalf("expected NodeExporter and ProcessExporter to remain approved: %+v", sel)
	}

	req := sel.ToPlanRequest(info)
	if req.EnableCadvisor {
		t.Fatal("expected EnableCadvisor=false when denied")
	}
	if !req.EnableNodeExporter || !req.EnableProcessExporter || !req.EnablePrometheus {
		t.Fatalf("expected other components enabled: %+v", req)
	}

	tmp := t.TempDir()
	opts := loader.DefaultInstallOptions()
	opts.Paths = loader.Paths{
		AppDir:     filepath.Join(tmp, "opt"),
		ConfigDir:  filepath.Join(tmp, "etc"),
		DataDir:    filepath.Join(tmp, "var/lib"),
		LogDir:     filepath.Join(tmp, "var/log"),
		SystemdDir: filepath.Join(tmp, "systemd"),
	}
	_ = os.MkdirAll(opts.Paths.SystemdDir, 0o755)

	plan, err := loader.BuildInstallPlan(info, req, opts)
	if err != nil {
		t.Fatalf("BuildInstallPlan failed: %v", err)
	}
	for _, c := range plan.Components {
		if c.Name == loader.Versions.Cadvisor.Name {
			t.Fatalf("cAdvisor must not appear in planned components when denied")
		}
	}
	for _, tgt := range plan.ScrapeTargets {
		if tgt.JobName == "cadvisor" {
			t.Fatalf("cadvisor scrape target must not appear when denied")
		}
	}
	promCfg := loader.RenderPrometheusConfig(plan.HostLabel, plan.ScrapeTargets)
	if strings.Contains(promCfg, "cadvisor") {
		t.Fatalf("generated prometheus.yml must not include cadvisor when denied:\n%s", promCfg)
	}

	rendered := out.String()
	for _, want := range []string{
		"[1] Restricted (Recommended) [DEFAULT]",
		"[2] Privileged (Advanced)",
		"Recommended for most servers.",
		"Advanced profile: grants cAdvisor broader access to the host.",
		"[DRY-RUN] No host modifications will occur for any choice.",
		"Invalid selection: enter 1 (Restricted), 2 (Privileged), or 0 (Deny).",
	} {
		if !strings.Contains(rendered, want) {
			t.Errorf("expected consent prompt output to contain %q\n%s", want, rendered)
		}
	}
}

func TestCadvisorConsentDenyOnlySelectionAndEOFSafeDefault(t *testing.T) {
	info := sampleSystemInfo()

	// Selecting only Container Monitoring and denying leaves no approved components.
	input := strings.NewReader("5 8\ndeny\n")
	var out bytes.Buffer
	menu := NewMenu(input, &out, nil)

	sel, err := menu.PromptSelections(info)
	if err != nil {
		t.Fatalf("PromptSelections failed: %v", err)
	}
	_, allowed, cancelled, err := menu.PromptCadvisorSecurityProfile(info, false)
	if err != nil || cancelled || allowed {
		t.Fatalf("expected deny without cancel/error, got allowed=%v cancelled=%v err=%v", allowed, cancelled, err)
	}
	sel.ContainerConsentDenied = true

	if sel.HasApprovedComponents() || sel.NeedsPrometheus() {
		t.Fatalf("expected no approved components when only cAdvisor was selected and denied: %+v", sel)
	}
	req := sel.ToPlanRequest(info)
	if req.EnableCadvisor || req.EnablePrometheus || len(req.UnsupportedFeatures) == 0 {
		t.Fatalf("unexpected PlanRequest for empty denied plan: %+v", req)
	}

	// EOF at profile prompt must cancel rather than enabling privileged mode.
	eofMenu := NewMenu(strings.NewReader(""), &out, nil)
	profEOF, allowedEOF, cancelledEOF, err := eofMenu.PromptCadvisorSecurityProfile(info, false)
	if err != nil || allowedEOF || !cancelledEOF || profEOF != loader.CadvisorProfileRestricted {
		t.Fatalf("expected restricted/allowed=false/cancelled=true on EOF, got prof=%v allowed=%v cancelled=%v err=%v", profEOF, allowedEOF, cancelledEOF, err)
	}

	// Declining Privileged confirmation must return to Restricted.
	declineMenu := NewMenu(strings.NewReader("2\nno\n"), &out, nil)
	profDecline, allowedDecline, cancelledDecline, err := declineMenu.PromptCadvisorSecurityProfile(info, false)
	if err != nil || cancelledDecline || !allowedDecline || profDecline != loader.CadvisorProfileRestricted {
		t.Fatalf("expected fallback to Restricted when declining Privileged, got prof=%v allowed=%v cancelled=%v err=%v", profDecline, allowedDecline, cancelledDecline, err)
	}

	// Explicit confirmation enables Privileged.
	privMenu := NewMenu(strings.NewReader("2\nconfirm-privileged\n"), &out, nil)
	profPriv, allowedPriv, cancelledPriv, err := privMenu.PromptCadvisorSecurityProfile(info, false)
	if err != nil || cancelledPriv || !allowedPriv || profPriv != loader.CadvisorProfilePrivileged {
		t.Fatalf("expected Privileged after explicit confirm, got prof=%v allowed=%v cancelled=%v err=%v", profPriv, allowedPriv, cancelledPriv, err)
	}
}
