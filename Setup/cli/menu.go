package cli

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"strings"

	"server-monitoring/setup/detector"
	"server-monitoring/setup/loader"
	"server-monitoring/setup/logging"
)

const (
	ProductName    = "Server Monitoring Setup"
	ProductVersion = "0.2.0"
)

// Selection captures the user's chosen monitoring capabilities and explicit consent state.
type Selection struct {
	CPU                     bool
	Memory                  bool
	Disk                    bool
	Network                 bool
	Container               bool
	CadvisorProfile         loader.CadvisorProfile
	ContainerConsentGranted bool
	ContainerConsentDenied  bool
	Process                 bool
	PortViewer              bool
	Cancelled               bool
}

// NeedsNodeExporter reports whether any Node Exporter-backed feature was chosen.
func (s Selection) NeedsNodeExporter() bool {
	return s.CPU || s.Memory || s.Disk || s.Network
}

// HasApprovedComponents reports whether at least one approved component remains to install.
func (s Selection) HasApprovedComponents() bool {
	return s.NeedsNodeExporter() || (s.Container && s.ContainerConsentGranted) || s.Process || s.PortViewer
}

// NeedsPrometheus reports whether Prometheus should be installed and configured.
func (s Selection) NeedsPrometheus() bool {
	return s.HasApprovedComponents()
}

// SupportedFeatures returns the names of all selected and approved monitoring capabilities.
func (s Selection) SupportedFeatures() []string {
	var out []string
	if s.CPU {
		out = append(out, "CPU Monitoring")
	}
	if s.Memory {
		out = append(out, "Memory Monitoring")
	}
	if s.Disk {
		out = append(out, "Disk & Filesystem Monitoring")
	}
	if s.Network {
		out = append(out, "Network Monitoring")
	}
	if s.Container && s.ContainerConsentGranted {
		out = append(out, "Container Monitoring")
	}
	if s.Process {
		out = append(out, "Process Monitoring")
	}
	if s.PortViewer {
		out = append(out, "Port Viewer (Active TCP/UDP ports)")
	}
	return out
}

// HasAny reports whether at least one option is toggled on.
func (s Selection) HasAny() bool {
	return s.CPU || s.Memory || s.Disk || s.Network || s.Container || s.Process || s.PortViewer
}

// ToPlanRequest converts approved user selections into a loader.PlanRequest.
func (s Selection) ToPlanRequest(info *detector.SystemInfo) loader.PlanRequest {
	var skipped []string
	enableCadvisor := s.Container && s.ContainerConsentGranted
	if s.Container && s.ContainerConsentDenied {
		skipped = append(skipped, "Container Monitoring (denied by user; skipped)")
	} else if enableCadvisor {
		if ok, _, reason := loader.CheckCadvisorSupport(info); !ok {
			skipped = append(skipped, "Container Monitoring ("+reason+")")
		}
	}
	return loader.PlanRequest{
		EnableNodeExporter:    s.NeedsNodeExporter(),
		EnableCadvisor:        enableCadvisor,
		CadvisorProfile:       s.CadvisorProfile,
		EnableProcessExporter: s.Process,
		EnablePortViewer:      s.PortViewer,
		EnablePrometheus:      s.NeedsPrometheus(),
		SupportedFeatures:     s.SupportedFeatures(),
		UnsupportedFeatures:   skipped,
	}
}

// Menu drives the interactive terminal interface.
type Menu struct {
	in     *bufio.Scanner
	out    io.Writer
	logger *logging.ComponentLogger
}

// NewMenu constructs an interactive Menu using the given reader, writer, and logger.
func NewMenu(in io.Reader, out io.Writer, logger *logging.Logger) *Menu {
	if in == nil {
		in = os.Stdin
	}
	if out == nil {
		out = os.Stdout
	}
	var clog *logging.ComponentLogger
	if logger != nil {
		clog = logger.WithComponent("cli")
	}
	return &Menu{
		in:     bufio.NewScanner(in),
		out:    out,
		logger: clog,
	}
}

// DisplaySystemInfo prints the product banner and detected host environment details.
func (m *Menu) DisplaySystemInfo(info *detector.SystemInfo) {
	fmt.Fprintf(m.out, "\n============================================================\n")
	fmt.Fprintf(m.out, "  %s v%s\n", ProductName, ProductVersion)
	fmt.Fprintf(m.out, "============================================================\n")
	fmt.Fprintf(m.out, "Detected Host Environment:\n")
	fmt.Fprintf(m.out, "  Hostname         : %s\n", info.Hostname)
	fmt.Fprintf(m.out, "  Operating System : %s\n", info.OS)
	fmt.Fprintf(m.out, "  Distribution     : %s (id=%s, version=%s)\n", info.DistroPretty, info.DistroID, info.DistroVersion)
	fmt.Fprintf(m.out, "  Architecture     : %s (raw: %s)\n", info.Arch, info.RawArch)
	fmt.Fprintf(m.out, "  Kernel Version   : %s\n", info.KernelVersion)
	fmt.Fprintf(m.out, "  CPU Cores        : %s\n", info.FormatCPUCores())
	fmt.Fprintf(m.out, "  Total RAM        : %s\n", info.FormatRAM())
	fmt.Fprintf(m.out, "  Init System      : %s\n", info.InitSystem)
	fmt.Fprintf(m.out, "  cgroups Version  : %s\n", info.CgroupsVersion)
	fmt.Fprintf(m.out, "  Container Runtime: %s\n", info.Containers.Summary)
	if info.Containers.DockerInstalled {
		ds := info.Containers.DockerSocket
		mode := "rootful"
		if ds.Rootless {
			mode = "rootless"
		}
		fmt.Fprintf(m.out, "  Docker Socket    : path=%s mode=%s uid=%d gid=%d perms=%s access=%s verified=%v\n",
			ds.Path, mode, ds.OwnerUID, ds.OwnerGID, ds.ModeString, ds.AccessMethod, ds.Verified)
	}
	if info.ProcFS.Notes != "" {
		fmt.Fprintf(m.out, "  ProcFS Visibility: %s\n", info.ProcFS.Notes)
	}

	if info.FilesystemsKnown && len(info.Filesystems) > 0 {
		fmt.Fprintf(m.out, "  Filesystems      :\n")
		for _, fs := range info.Filesystems {
			if fs.SizeKnown {
				fmt.Fprintf(m.out, "    - %-12s (%s) %.1f GiB free / %.1f GiB total\n",
					fs.MountPoint, fs.FSType, bytesToGiB(fs.AvailableBytes), bytesToGiB(fs.TotalBytes))
			} else {
				fmt.Fprintf(m.out, "    - %-12s (%s) capacity unavailable\n", fs.MountPoint, fs.FSType)
			}
		}
	} else {
		fmt.Fprintf(m.out, "  Filesystems      : unavailable\n")
	}

	if len(info.DetectionWarnings) > 0 {
		fmt.Fprintf(m.out, "  Warnings:\n")
		for _, w := range info.DetectionWarnings {
			fmt.Fprintf(m.out, "    ! %s\n", w)
		}
	}
	fmt.Fprintf(m.out, "------------------------------------------------------------\n")
}

// PromptSelections presents the interactive monitoring menu until the user
// confirms a valid selection or exits.
func (m *Menu) PromptSelections(info *detector.SystemInfo) (Selection, error) {
	var sel Selection
	containerOK, _, containerReason := loader.CheckCadvisorSupport(info)

	for {
		m.renderMenu(sel, info)
		fmt.Fprint(m.out, "\nEnter option(s) (e.g. 1 2 3 9, 7 to select all, 8 to continue, 0 to exit): ")

		if !m.in.Scan() {
			if err := m.in.Err(); err != nil {
				return Selection{Cancelled: true}, fmt.Errorf("read menu input: %w", err)
			}
			return Selection{Cancelled: true}, nil
		}

		raw := strings.TrimSpace(m.in.Text())
		if raw == "" {
			fmt.Fprintln(m.out, "Invalid input: please enter a menu number (0-9).")
			m.logWarn("Empty input entered in monitoring menu")
			continue
		}

		tokens := tokenizeInput(raw)
		continueSelected := false
		invalidToken := false

		for _, tok := range tokens {
			switch tok {
			case "0":
				m.logInfo("User exited setup from monitoring menu")
				return Selection{Cancelled: true}, nil
			case "1":
				sel.CPU = !sel.CPU
				m.logToggle("CPU monitoring", sel.CPU)
			case "2":
				sel.Memory = !sel.Memory
				m.logToggle("Memory monitoring", sel.Memory)
			case "3":
				sel.Disk = !sel.Disk
				m.logToggle("Disk & Filesystem monitoring", sel.Disk)
			case "4":
				sel.Network = !sel.Network
				m.logToggle("Network monitoring", sel.Network)
			case "5":
				sel.Container = !sel.Container
				m.logToggle("Container monitoring", sel.Container)
				if sel.Container && !containerOK {
					fmt.Fprintf(m.out, "Warning: Container Monitoring prerequisites not met (%s); plan will be marked BLOCKED.\n", containerReason)
					m.logWarn("User selected Container monitoring while runtime unavailable: %s", containerReason)
				}
			case "6":
				sel.Process = !sel.Process
				m.logToggle("Process monitoring", sel.Process)
				if sel.Process && info != nil && info.ProcFS.HidePID != "" && info.ProcFS.HidePID != "0" {
					fmt.Fprintf(m.out, "Note: %s\n", info.ProcFS.Notes)
				}
			case "7":
				sel.CPU = true
				sel.Memory = true
				sel.Disk = true
				sel.Network = true
				sel.Container = true
				sel.Process = true
				sel.PortViewer = true
				m.logInfo("User selected all monitoring options")
				if !containerOK {
					fmt.Fprintf(m.out, "Selected all options. Warning: Container Monitoring unavailable (%s).\n", containerReason)
					m.logWarn("Container monitoring selected via Select All while unavailable: %s", containerReason)
				}
			case "8":
				continueSelected = true
			case "9":
				sel.PortViewer = !sel.PortViewer
				m.logToggle("Port Viewer (Active TCP/UDP ports)", sel.PortViewer)
				if sel.PortViewer && info != nil && info.ProcFS.HidePID != "" && info.ProcFS.HidePID != "0" && info.ProcFS.HidePID != "off" {
					fmt.Fprintf(m.out, "Note: /proc hidepid=%s detected; cross-user port attribution requires CAP_SYS_PTRACE or hidepid group.\n", info.ProcFS.HidePID)
				}
			default:
				fmt.Fprintf(m.out, "Invalid option %q. Valid options are 0 through 9.\n", tok)
				m.logWarn("Invalid menu option entered: %q", tok)
				invalidToken = true
			}
		}

		if invalidToken || !continueSelected {
			continue
		}

		if !sel.HasAny() {
			fmt.Fprintln(m.out, "No monitoring features selected. Please select at least one feature (1-6) or 0 to exit.")
			m.logWarn("User attempted to continue with empty selection")
			continue
		}

		return sel, nil
	}
}

// PromptCadvisorSecurityProfile presents the Restricted (default) and Privileged
// security profiles for cAdvisor, requiring explicit confirmation for Privileged
// and never silently enabling Privileged on EOF, empty, or invalid input.
func (m *Menu) PromptCadvisorSecurityProfile(info *detector.SystemInfo, dryRun bool) (profile loader.CadvisorProfile, allowed bool, cancelled bool, err error) {
	rel := loader.Versions.Cadvisor
	supported, runtimeName, reason := loader.CheckCadvisorSupport(info)
	if runtimeName == "" {
		runtimeName = "docker/podman"
	}

	restrictedMounts := loader.CadvisorMounts(info, runtimeName, loader.CadvisorProfileRestricted)
	privilegedMounts := loader.CadvisorMounts(info, runtimeName, loader.CadvisorProfilePrivileged)

	fmt.Fprintf(m.out, "\n============================================================\n")
	fmt.Fprintf(m.out, "  Container Monitoring Security Profile (%s %s)\n", rel.Name, rel.Label)
	fmt.Fprintf(m.out, "============================================================\n")
	if !supported {
		fmt.Fprintf(m.out, "Runtime Prerequisite Warning: %s\n\n", reason)
	}

	fmt.Fprintln(m.out, "[1] Restricted (Recommended) [DEFAULT]")
	fmt.Fprintln(m.out, "    \"Recommended for most servers. cAdvisor receives only the host information and access")
	fmt.Fprintln(m.out, "     required for monitoring. Host filesystem mounts are read-only, Linux capabilities are")
	fmt.Fprintln(m.out, "     dropped, and Docker API access is restricted. Some advanced metrics may be unavailable.")
	fmt.Fprintln(m.out, "     This reduces risk but does not guarantee complete isolation.\"")
	fmt.Fprintln(m.out, "    Permissions   : --cap-drop=ALL, --security-opt=no-new-privileges:true, --read-only, --cpus=0.5, --memory=256m")
	fmt.Fprintf(m.out, "    Host Mounts   : %s (all :ro, NO direct Docker socket)\n", strings.Join(restrictedMounts, ", "))
	fmt.Fprintf(m.out, "    Docker API    : Read-only proxy (%s) on internal-only network %s (GET/HEAD allowlist, Config.Env redacted)\n",
		loader.DockerProxyServiceName, loader.CadvisorInternalNetwork)
	fmt.Fprintln(m.out, "    Metrics Avail : Container CPU, memory, network, filesystem, and container discovery")
	fmt.Fprintln(m.out, "    Unavailable   : Kernel /dev/kmsg OOM events, perf events, and container Env metadata")

	fmt.Fprintln(m.out, "\n[2] Privileged (Advanced)")
	fmt.Fprintln(m.out, "    \"Advanced profile: grants cAdvisor broader access to the host. Depending on the")
	fmt.Fprintln(m.out, "     permissions required, a compromised cAdvisor process could access sensitive host")
	fmt.Fprintln(m.out, "     resources or affect other workloads. Use this only on servers where you trust the")
	fmt.Fprintln(m.out, "     monitoring software and understand the security implications. For sensitive")
	fmt.Fprintln(m.out, "     production servers, prefer Restricted.\"")
	fmt.Fprintln(m.out, "    Permissions   : --privileged (full host device/kernel access), --device=/dev/kmsg (if present)")
	fmt.Fprintf(m.out, "    Host Mounts   : %s\n", strings.Join(privilegedMounts, ", "))
	fmt.Fprintln(m.out, "    Docker API    : Direct Docker socket mount (Note: :ro on docker.sock does NOT make Docker API operations read-only)")
	fmt.Fprintln(m.out, "    Metrics Avail : All container metrics including kernel /dev/kmsg events")
	fmt.Fprintln(m.out, "    Security Risk : Significantly increases the impact of a cAdvisor vulnerability")

	fmt.Fprintln(m.out, "\n[0] Deny / Skip Container Monitoring")
	if dryRun {
		fmt.Fprintln(m.out, "\n[DRY-RUN] No host modifications will occur for any choice.")
	}

	if m.logger != nil {
		m.logger.Info("Displayed cAdvisor security profile selection (default=Restricted)")
	}

	for {
		fmt.Fprint(m.out, "\nSelect cAdvisor security profile [1=Restricted (default), 2=Privileged, 0=Deny]: ")
		if !m.in.Scan() {
			if scanErr := m.in.Err(); scanErr != nil {
				return loader.CadvisorProfileRestricted, false, true, fmt.Errorf("read cAdvisor profile input: %w", scanErr)
			}
			m.logWarn("EOF received at cAdvisor profile prompt; cancelling without enabling privileged mode")
			return loader.CadvisorProfileRestricted, false, true, nil
		}

		ans := strings.ToLower(strings.TrimSpace(m.in.Text()))
		switch ans {
		case "", "1", "restricted":
			m.logInfo("Selected cAdvisor profile: Restricted (Recommended)")
			return loader.CadvisorProfileRestricted, true, false, nil
		case "0", "deny", "skip":
			m.logWarn("User denied Container Monitoring (cAdvisor); skipping")
			return loader.CadvisorProfileRestricted, false, false, nil
		case "2", "privileged":
			fmt.Fprintln(m.out, "\nWARNING: Privileged profile significantly increases the impact of a cAdvisor vulnerability.")
			fmt.Fprintln(m.out, "A direct Docker socket mount, even with :ro, does NOT make Docker API operations read-only.")
			fmt.Fprint(m.out, "Type 'confirm-privileged' to proceed with Privileged, or anything else to return to Restricted: ")
			if !m.in.Scan() {
				m.logWarn("EOF/interrupted input at Privileged confirmation; falling back to Restricted")
				return loader.CadvisorProfileRestricted, true, false, nil
			}
			confirm := strings.ToLower(strings.TrimSpace(m.in.Text()))
			if confirm == "confirm-privileged" || confirm == "yes" {
				m.logWarn("User explicitly confirmed cAdvisor Privileged profile")
				return loader.CadvisorProfilePrivileged, true, false, nil
			}
			fmt.Fprintln(m.out, "Privileged profile declined. Returning to Restricted (Recommended) profile.")
			m.logInfo("User declined Privileged profile; using Restricted")
			return loader.CadvisorProfileRestricted, true, false, nil
		default:
			fmt.Fprintln(m.out, "Invalid selection: enter 1 (Restricted), 2 (Privileged), or 0 (Deny).")
			m.logWarn("Invalid cAdvisor profile selection: %q", ans)
		}
	}
}

// DisplaySummaryAndConfirm prints what will be installed from the shared InstallPlan
// and asks for final confirmation before Normal mode execution.
func (m *Menu) DisplaySummaryAndConfirm(plan *loader.InstallPlan) (bool, error) {
	loader.RenderPlanDetails(plan, "Installation Summary", m.out)

	if plan.Blocked || (plan.Precheck != nil && plan.Precheck.HasBlockingConflicts()) {
		var count int
		if plan.Precheck != nil {
			count = len(plan.Precheck.Conflicts)
			for _, c := range plan.Precheck.Conflicts {
				m.logError("Pre-check conflict: %s", c)
			}
		}
		return false, fmt.Errorf("installation plan is BLOCKED due to %d pre-installation conflict(s); no host changes were made", count)
	}

	fmt.Fprint(m.out, "\nProceed with installation? [y/N]: ")
	if !m.in.Scan() {
		if err := m.in.Err(); err != nil {
			return false, fmt.Errorf("read confirmation input: %w", err)
		}
		return false, nil
	}

	ans := strings.ToLower(strings.TrimSpace(m.in.Text()))
	confirmed := ans == "y" || ans == "yes"
	if confirmed {
		m.logInfo("User confirmed installation plan")
	} else {
		m.logInfo("User cancelled installation at confirmation prompt")
	}
	return confirmed, nil
}

func (m *Menu) renderMenu(sel Selection, info *detector.SystemInfo) {
	neStatus := fmt.Sprintf("Available - %s %s", loader.Versions.NodeExporter.Name, loader.Versions.NodeExporter.Label)

	cadOK, runtimeName, cadReason := loader.CheckCadvisorSupport(info)
	cadStatus := fmt.Sprintf("Unavailable - %s", cadReason)
	if cadOK {
		cadStatus = fmt.Sprintf("Available - %s %s via %s", loader.Versions.Cadvisor.Name, loader.Versions.Cadvisor.Label, runtimeName)
	}

	peStatus := fmt.Sprintf("Available - %s %s", loader.Versions.ProcessExporter.Name, loader.Versions.ProcessExporter.Label)
	if info != nil && info.ProcFS.HidePID != "" && info.ProcFS.HidePID != "0" && info.ProcFS.HidePID != "off" {
		peStatus += fmt.Sprintf(" (limited: /proc hidepid=%s)", info.ProcFS.HidePID)
	}

	pvStatus := fmt.Sprintf("Available - %s %s (local prebuilt)", loader.Versions.PortViewer.Name, loader.Versions.PortViewer.Label)
	if info != nil && info.ProcFS.HidePID != "" && info.ProcFS.HidePID != "0" && info.ProcFS.HidePID != "off" {
		pvStatus += fmt.Sprintf(" (note: /proc hidepid=%s)", info.ProcFS.HidePID)
	}

	fmt.Fprintln(m.out, "\nWhat would you like to monitor?")
	fmt.Fprintf(m.out, "  %s [1] CPU Monitoring                 (%s)\n", mark(sel.CPU), neStatus)
	fmt.Fprintf(m.out, "  %s [2] Memory Monitoring              (%s)\n", mark(sel.Memory), neStatus)
	fmt.Fprintf(m.out, "  %s [3] Disk & Filesystem Monitoring   (%s)\n", mark(sel.Disk), neStatus)
	fmt.Fprintf(m.out, "  %s [4] Network Monitoring             (%s)\n", mark(sel.Network), neStatus)
	fmt.Fprintf(m.out, "  %s [5] Container Monitoring           (%s)\n", mark(sel.Container), cadStatus)
	fmt.Fprintf(m.out, "  %s [6] Process Monitoring             (%s)\n", mark(sel.Process), peStatus)
	fmt.Fprintf(m.out, "  %s [9] Port Viewer (Active TCP/UDP)   (%s)\n", mark(sel.PortViewer), pvStatus)
	fmt.Fprintln(m.out)
	fmt.Fprintln(m.out, "      [7] Select All")
	fmt.Fprintln(m.out, "      [8] Continue")
	fmt.Fprintln(m.out, "      [0] Exit")
}

func mark(selected bool) string {
	if selected {
		return "[x]"
	}
	return "[ ]"
}

func tokenizeInput(raw string) []string {
	cleaned := strings.ReplaceAll(raw, ",", " ")
	return strings.Fields(cleaned)
}

func bytesToGiB(b uint64) float64 {
	return float64(b) / (1024 * 1024 * 1024)
}

func (m *Menu) logToggle(name string, selected bool) {
	if m.logger == nil {
		return
	}
	if selected {
		m.logger.Info("User selected %s", name)
	} else {
		m.logger.Info("User deselected %s", name)
	}
}

func (m *Menu) logInfo(format string, args ...any) {
	if m.logger != nil {
		m.logger.Info(format, args...)
	}
}

func (m *Menu) logWarn(format string, args ...any) {
	if m.logger != nil {
		m.logger.Warn(format, args...)
	}
}

func (m *Menu) logError(format string, args ...any) {
	if m.logger != nil {
		m.logger.Error(format, args...)
	}
}
