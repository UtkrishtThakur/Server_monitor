package loader

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"server-monitoring/setup/detector"
)

// PortCheckResult reports whether a required localhost port is currently occupied.
type PortCheckResult struct {
	Port           int
	Address        string
	Component      string
	Occupied       bool
	ManagedService bool
	Status         string
}

// ExistingArtifact describes an existing binary, config file, data directory, or systemd service.
type ExistingArtifact struct {
	Kind    string
	Name    string
	Path    string
	Present bool
	Managed bool
	HasData bool
	Detail  string
}

// DiskSpaceCheck reports estimated free space on a target installation mount.
type DiskSpaceCheck struct {
	Path           string
	AvailableBytes uint64
	Known          bool
	MinimumBytes   uint64
	Sufficient     bool
}

// PrecheckReport summarizes read-only pre-installation checks performed before execution.
type PrecheckReport struct {
	PortChecks     []PortCheckResult
	Artifacts      []ExistingArtifact
	DiskChecks     []DiskSpaceCheck
	RuntimeReady   bool
	RuntimeSummary string
	ProcNotes      string
	RunningAsRoot  bool
	Warnings       []string
	Conflicts      []string
}

// HasBlockingConflicts reports whether any conflict prevents guaranteed safe installation.
func (r *PrecheckReport) HasBlockingConflicts() bool {
	return len(r.Conflicts) > 0
}

type precheckEnv struct {
	procNetTCPPaths []string
	systemdDirs     []string
	dialPort        func(port int) bool
	isServiceActive func(service string) bool
	checkBinaryVer  func(binPath, expectedVersion string) bool
	availBytes      func(path string) (uint64, bool)
	geteuid         func() int
}

func defaultPrecheckEnv() precheckEnv {
	return precheckEnv{
		procNetTCPPaths: []string{"/proc/net/tcp", "/proc/net/tcp6"},
		systemdDirs:     []string{"/etc/systemd/system", "/lib/systemd/system", "/usr/lib/systemd/system"},
		dialPort:        dialLocalhostPort,
		isServiceActive: checkSystemdServiceActive,
		checkBinaryVer:  IsBinaryVersionInstalled,
		availBytes:      detector.AvailableBytesForPath,
		geteuid:         os.Geteuid,
	}
}

// RunPreInstallChecks performs non-mutating checks for port availability, existing
// installations, systemd services, configuration files, data directories, runtime
// prerequisites, permissions, and disk space.
func RunPreInstallChecks(sysInfo *detector.SystemInfo, req PlanRequest, opts InstallOptions) *PrecheckReport {
	return runPreInstallChecksWithEnv(sysInfo, req, opts, defaultPrecheckEnv())
}

func runPreInstallChecksWithEnv(sysInfo *detector.SystemInfo, req PlanRequest, opts InstallOptions, env precheckEnv) *PrecheckReport {
	report := &PrecheckReport{
		RunningAsRoot: env.geteuid != nil && env.geteuid() == 0,
	}
	paths := opts.Paths

	if !report.RunningAsRoot {
		report.Warnings = append(report.Warnings, "current user is non-root; normal installation requires root privileges (sudo)")
	}

	checkPort := func(rel ComponentRelease) {
		occupied := isPortListeningInProc(env.procNetTCPPaths, rel.Port) || env.dialPort(rel.Port)
		unitName := rel.ServiceName + ".service"
		managedActive := env.isServiceActive(unitName)
		res := PortCheckResult{
			Port:           rel.Port,
			Address:        rel.ListenAddr,
			Component:      rel.Name,
			Occupied:       occupied,
			ManagedService: managedActive,
		}
		switch {
		case occupied && managedActive:
			res.Status = fmt.Sprintf("occupied by existing managed service %s (safe idempotent update)", unitName)
			report.Warnings = append(report.Warnings, fmt.Sprintf("Port %d (%s) is in use by existing managed service %s", rel.Port, rel.ListenAddr, unitName))
		case occupied:
			res.Status = fmt.Sprintf("CONFLICT: occupied by another process on %s", rel.ListenAddr)
			report.Conflicts = append(report.Conflicts,
				fmt.Sprintf("port %d (%s) required for %s is already occupied by an external process", rel.Port, rel.ListenAddr, rel.Name))
		default:
			res.Status = "available"
		}
		report.PortChecks = append(report.PortChecks, res)
	}

	if req.EnableNodeExporter {
		checkPort(Versions.NodeExporter)
	}
	if req.EnableCadvisor {
		checkPort(Versions.Cadvisor)
	}
	if req.EnableProcessExporter {
		checkPort(Versions.ProcessExporter)
	}
	if req.EnablePortViewer {
		checkPort(Versions.PortViewer)
	}
	if req.EnablePrometheus {
		checkPort(Versions.Prometheus)
	}

	if req.EnableNodeExporter {
		rel := Versions.NodeExporter
		neBin := filepath.Join(paths.BinDir(), "node_exporter")
		report.Artifacts = append(report.Artifacts, inspectBinary("Node Exporter binary", neBin, rel.Version, env))

		neEnv := filepath.Join(paths.ConfigDir, "node_exporter", "flags.env")
		art, warn, conflict := inspectConfigFile("Node Exporter config", neEnv, nodeExporterMarker, opts.AllowConfigBackup)
		report.Artifacts = append(report.Artifacts, art)
		appendIfNonEmpty(&report.Warnings, warn)
		appendIfNonEmpty(&report.Conflicts, conflict)

		neUnit := filepath.Join(paths.SystemdDir, rel.ServiceName+".service")
		report.Artifacts = append(report.Artifacts, inspectManagedUnit(rel.ServiceName+".service", neUnit, nodeExporterMarker, env))
		appendIfNonEmpty(&report.Conflicts, checkExternalServiceCollision("node_exporter.service", env, paths.SystemdDir))
	}

	if req.EnableCadvisor {
		rel := Versions.Cadvisor
		supported, runtimeName, reason := CheckCadvisorSupport(sysInfo)
		report.RuntimeReady = supported
		if supported {
			report.RuntimeSummary = fmt.Sprintf("%s operational (cgroups=%s)", runtimeName, sysInfo.CgroupsVersion)
		} else {
			report.RuntimeSummary = "UNAVAILABLE: " + reason
			report.Conflicts = append(report.Conflicts, fmt.Sprintf("container monitoring unavailable: %s", reason))
		}

		cadUnit := filepath.Join(paths.SystemdDir, rel.ServiceName+".service")
		report.Artifacts = append(report.Artifacts, inspectManagedUnit(rel.ServiceName+".service", cadUnit, cadvisorMarker, env))
		appendIfNonEmpty(&report.Conflicts, checkExternalServiceCollision("cadvisor.service", env, paths.SystemdDir))
	}

	if req.EnableProcessExporter {
		rel := Versions.ProcessExporter
		peBin := filepath.Join(paths.BinDir(), "process-exporter")
		report.Artifacts = append(report.Artifacts, inspectBinary("Process Exporter binary", peBin, rel.Version, env))

		peCfg := filepath.Join(paths.ConfigDir, "process_exporter", "process-exporter.yml")
		art, warn, conflict := inspectConfigFile("Process Exporter config", peCfg, processExporterMarker, opts.AllowConfigBackup)
		report.Artifacts = append(report.Artifacts, art)
		appendIfNonEmpty(&report.Warnings, warn)
		appendIfNonEmpty(&report.Conflicts, conflict)

		peUnit := filepath.Join(paths.SystemdDir, rel.ServiceName+".service")
		report.Artifacts = append(report.Artifacts, inspectManagedUnit(rel.ServiceName+".service", peUnit, processExporterMarker, env))
		appendIfNonEmpty(&report.Conflicts, checkExternalServiceCollision("process-exporter.service", env, paths.SystemdDir))
		appendIfNonEmpty(&report.Conflicts, checkExternalServiceCollision("process_exporter.service", env, paths.SystemdDir))

		if sysInfo != nil {
			report.ProcNotes = sysInfo.ProcFS.Notes
			if sysInfo.ProcFS.Notes != "" {
				report.Warnings = append(report.Warnings, sysInfo.ProcFS.Notes)
			}
			if !sysInfo.ProcFS.Mounted {
				report.Warnings = append(report.Warnings, "/proc mount not detected in /proc/mounts; verify procfs availability on target host")
			}
		}
	}

	if req.EnablePortViewer {
		rel := Versions.PortViewer
		pvBin := filepath.Join(paths.BinDir(), "port-viewer")
		report.Artifacts = append(report.Artifacts, inspectBinary("Port Viewer binary", pvBin, rel.Version, env))

		pvUnit := filepath.Join(paths.SystemdDir, rel.ServiceName+".service")
		report.Artifacts = append(report.Artifacts, inspectManagedUnit(rel.ServiceName+".service", pvUnit, portViewerMarker, env))
		appendIfNonEmpty(&report.Conflicts, checkExternalServiceCollision("port-viewer.service", env, paths.SystemdDir))

		if sysInfo != nil {
			if report.ProcNotes == "" {
				report.ProcNotes = sysInfo.ProcFS.Notes
			}
			if sysInfo.ProcFS.HidePID != "" && sysInfo.ProcFS.HidePID != "0" && sysInfo.ProcFS.HidePID != "off" {
				report.Warnings = append(report.Warnings,
					fmt.Sprintf("Port Viewer: /proc hidepid=%s detected; cross-user process attribution may be limited without appropriate capabilities or hidepid group", sysInfo.ProcFS.HidePID))
			} else if sysInfo.ProcFS.Notes != "" && !req.EnableProcessExporter {
				report.Warnings = append(report.Warnings, sysInfo.ProcFS.Notes)
			}
			if !sysInfo.ProcFS.Mounted && !req.EnableProcessExporter {
				report.Warnings = append(report.Warnings, "/proc mount not detected in /proc/mounts; verify procfs availability on target host")
			}
		}
	}

	if req.EnablePrometheus {
		rel := Versions.Prometheus
		promBin := filepath.Join(paths.BinDir(), "prometheus")
		report.Artifacts = append(report.Artifacts, inspectBinary("Prometheus binary", promBin, rel.Version, env))

		promtoolBin := filepath.Join(paths.BinDir(), "promtool")
		report.Artifacts = append(report.Artifacts, inspectBinary("promtool binary", promtoolBin, rel.Version, env))

		promCfg := filepath.Join(paths.ConfigDir, "prometheus", "prometheus.yml")
		art, warn, conflict := inspectConfigFile("Prometheus config", promCfg, prometheusMarker, opts.AllowConfigBackup)
		report.Artifacts = append(report.Artifacts, art)
		appendIfNonEmpty(&report.Warnings, warn)
		appendIfNonEmpty(&report.Conflicts, conflict)

		promData := filepath.Join(paths.DataDir, "prometheus")
		dataArt := inspectDataDir("Prometheus TSDB data", promData)
		report.Artifacts = append(report.Artifacts, dataArt)
		if dataArt.Present && dataArt.HasData {
			report.Warnings = append(report.Warnings,
				fmt.Sprintf("Existing Prometheus metric data detected at %s; data will be preserved and never deleted", promData))
		}

		promUnit := filepath.Join(paths.SystemdDir, rel.ServiceName+".service")
		report.Artifacts = append(report.Artifacts, inspectManagedUnit(rel.ServiceName+".service", promUnit, prometheusMarker, env))
		appendIfNonEmpty(&report.Conflicts, checkExternalServiceCollision("prometheus.service", env, paths.SystemdDir))
	}

	if env.availBytes != nil {
		const (
			minAppBytes  uint64 = 250 * 1024 * 1024
			minDataBytes uint64 = 512 * 1024 * 1024
		)
		checkDisk := func(target string, minReq uint64) {
			avail, ok := env.availBytes(target)
			dc := DiskSpaceCheck{
				Path:           target,
				AvailableBytes: avail,
				Known:          ok,
				MinimumBytes:   minReq,
				Sufficient:     !ok || avail >= minReq,
			}
			report.DiskChecks = append(report.DiskChecks, dc)
			if ok && avail < minReq {
				report.Conflicts = append(report.Conflicts,
					fmt.Sprintf("insufficient free disk space at %s: %.1f MiB available, require at least %.1f MiB",
						target, float64(avail)/(1024*1024), float64(minReq)/(1024*1024)))
			}
		}
		checkDisk(paths.AppDir, minAppBytes)
		if req.EnablePrometheus {
			checkDisk(paths.DataDir, minDataBytes)
		}
	}

	return report
}

func appendIfNonEmpty(slice *[]string, val string) {
	if val != "" {
		*slice = append(*slice, val)
	}
}

func inspectBinary(name, binPath, expectedVersion string, env precheckEnv) ExistingArtifact {
	art := ExistingArtifact{
		Kind: "binary",
		Name: name,
		Path: binPath,
	}
	info, err := os.Stat(binPath)
	if err != nil {
		if os.IsNotExist(err) {
			art.Detail = "not installed"
			return art
		}
		art.Detail = fmt.Sprintf("stat failed: %v", err)
		return art
	}
	art.Present = true
	if info.IsDir() {
		art.Detail = "unexpected directory at binary path"
		return art
	}
	if env.checkBinaryVer(binPath, expectedVersion) {
		art.Managed = true
		art.Detail = fmt.Sprintf("installed at pinned version %s (download skipped)", expectedVersion)
		return art
	}
	art.Detail = fmt.Sprintf("installed (version differs from pinned %s; would update binary)", expectedVersion)
	return art
}

func inspectConfigFile(name, cfgPath, marker string, allowBackup bool) (ExistingArtifact, string, string) {
	art := ExistingArtifact{
		Kind: "config",
		Name: name,
		Path: cfgPath,
	}
	raw, err := os.ReadFile(cfgPath)
	if err != nil {
		if os.IsNotExist(err) {
			art.Detail = "not present (will be created)"
			return art, "", ""
		}
		art.Detail = fmt.Sprintf("unreadable: %v", err)
		return art, "", fmt.Sprintf("cannot read existing configuration %s: %v", cfgPath, err)
	}

	art.Present = true
	if marker != "" && strings.Contains(string(raw), marker) {
		art.Managed = true
		art.Detail = "existing Setup-managed config (safe update with backup if changed)"
		return art, fmt.Sprintf("Existing managed configuration found at %s (preserved if unchanged, backed up before update)", cfgPath), ""
	}

	if allowBackup {
		art.Detail = "existing user-managed config (will be backed up before updating)"
		return art, fmt.Sprintf("Existing user configuration at %s will be backed up before updating (--allow-config-backup)", cfgPath), ""
	}

	art.Detail = "CONFLICT: existing user-managed config (would not overwrite)"
	conflict := fmt.Sprintf("existing unmanaged configuration at %s; never silently overwritten (review manually or re-run with --allow-config-backup)", cfgPath)
	return art, "", conflict
}

func inspectDataDir(name, dataPath string) ExistingArtifact {
	art := ExistingArtifact{
		Kind: "data",
		Name: name,
		Path: dataPath,
	}
	entries, err := os.ReadDir(dataPath)
	if err != nil {
		if os.IsNotExist(err) {
			art.Detail = "not present (will be created)"
			return art
		}
		art.Detail = fmt.Sprintf("unreadable: %v", err)
		return art
	}
	art.Present = true
	if len(entries) > 0 {
		art.HasData = true
		art.Detail = fmt.Sprintf("exists with %d item(s) (existing metric data preserved)", len(entries))
		return art
	}
	art.Detail = "exists (empty; preserved)"
	return art
}

func inspectManagedUnit(unitName, unitPath, marker string, env precheckEnv) ExistingArtifact {
	art := ExistingArtifact{
		Kind: "service",
		Name: unitName,
		Path: unitPath,
	}
	raw, err := os.ReadFile(unitPath)
	if err != nil {
		if os.IsNotExist(err) {
			art.Detail = "not installed (will be created and enabled at boot)"
			return art
		}
		art.Detail = fmt.Sprintf("unreadable: %v", err)
		return art
	}
	art.Present = true
	art.Managed = strings.Contains(string(raw), marker)
	if env.isServiceActive(unitName) {
		art.Detail = "installed and currently active"
	} else {
		art.Detail = "installed (currently inactive)"
	}
	return art
}

func checkExternalServiceCollision(unitName string, env precheckEnv, customSystemdDir string) string {
	dirs := append([]string{}, env.systemdDirs...)
	if customSystemdDir != "" {
		dirs = append([]string{customSystemdDir}, dirs...)
	}

	unitPresent := false
	unitPath := ""
	for _, d := range dirs {
		p := filepath.Join(d, unitName)
		if _, err := os.Stat(p); err == nil {
			unitPresent = true
			unitPath = p
			break
		}
	}

	if env.isServiceActive(unitName) {
		return fmt.Sprintf("existing external systemd service %s is active (stop/disable it before running Setup to avoid conflicts)", unitName)
	}
	if unitPresent {
		return fmt.Sprintf("existing external systemd unit found at %s; resolve or remove conflict before normal installation", unitPath)
	}
	return ""
}

func isPortListeningInProc(paths []string, targetPort int) bool {
	hexPort := fmt.Sprintf("%04X", targetPort)
	for _, path := range paths {
		data, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		scanner := bufio.NewScanner(strings.NewReader(string(data)))
		first := true
		for scanner.Scan() {
			if first {
				first = false
				continue
			}
			fields := strings.Fields(scanner.Text())
			if len(fields) < 4 {
				continue
			}
			if fields[3] != "0A" {
				continue
			}
			_, portPart, ok := strings.Cut(fields[1], ":")
			if !ok {
				continue
			}
			if strings.EqualFold(portPart, hexPort) {
				if parsed, err := strconv.ParseInt(portPart, 16, 32); err == nil && int(parsed) == targetPort {
					return true
				}
			}
		}
	}
	return false
}

func dialLocalhostPort(port int) bool {
	conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), 200*time.Millisecond)
	if err != nil {
		return false
	}
	_ = conn.Close()
	return true
}

func checkSystemdServiceActive(serviceName string) bool {
	if _, err := exec.LookPath("systemctl"); err != nil {
		return false
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	return exec.CommandContext(ctx, "systemctl", "is-active", "--quiet", serviceName).Run() == nil
}
