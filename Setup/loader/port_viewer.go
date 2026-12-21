package loader

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"server-monitoring/setup/detector"
	"server-monitoring/setup/logging"
)

const portViewerMarker = "# Managed by Server Monitoring Setup"

// PortViewerExecCommand returns the exact systemd ExecStart command for Port Viewer.
func PortViewerExecCommand(paths Paths, listenAddr string) string {
	addr := strings.TrimSpace(listenAddr)
	if addr == "" {
		addr = Versions.PortViewer.ListenAddr
	}
	return fmt.Sprintf("%s/port-viewer --listen=%s", paths.BinDir(), addr)
}

// PortViewerSecuritySettings returns the least-privilege systemd capabilities and
// hardening directives applied to Port Viewer.
func PortViewerSecuritySettings() []string {
	return []string{
		"AmbientCapabilities=CAP_DAC_READ_SEARCH CAP_SYS_PTRACE",
		"CapabilityBoundingSet=CAP_DAC_READ_SEARCH CAP_SYS_PTRACE",
		"NoNewPrivileges=true",
		"ProtectSystem=strict",
		"ProtectHome=true",
		"PrivateTmp=true",
	}
}

// PortViewerBinaryCandidates returns the ordered list of prebuilt Port Viewer binary
// paths searched during installation without requiring Go on the target host.
func PortViewerBinaryCandidates(targetArch string) []string {
	var names []string
	if arch := strings.TrimSpace(targetArch); arch != "" {
		names = append(names, "port-viewer-linux-"+arch)
	}
	names = append(names, "port-viewer")

	var bases []string
	if exe, err := os.Executable(); err == nil {
		exeDir := filepath.Dir(exe)
		bases = append(bases, exeDir, filepath.Join(exeDir, "..", "..", "Port_Viewer", "bin"))
	}
	bases = append(bases,
		filepath.Join("bin"),
		filepath.Join("Port_Viewer", "bin"),
		filepath.Join("..", "Port_Viewer", "bin"),
	)

	var candidates []string
	seen := make(map[string]bool)
	for _, name := range names {
		for _, base := range bases {
			p := filepath.Clean(filepath.Join(base, name))
			if seen[p] {
				continue
			}
			seen[p] = true
			candidates = append(candidates, p)
		}
	}
	return candidates
}

// InstallPortViewerBinary copies the prebuilt Port Viewer binary (preferring an
// architecture-matched port-viewer-linux-<arch> when present) into
// paths.BinDir()/port-viewer with 0755 permissions.
func InstallPortViewerBinary(paths Paths, targetArch string, logger *logging.Logger) (string, error) {
	return installPortViewerBinaryFromCandidates(paths, PortViewerBinaryCandidates(targetArch), logger)
}

func installPortViewerBinaryFromCandidates(paths Paths, candidates []string, logger *logging.Logger) (string, error) {
	clog := logger.WithComponent("port_viewer")
	destPath := filepath.Join(paths.BinDir(), "port-viewer")

	var srcPath string
	for _, c := range candidates {
		info, err := os.Stat(c)
		if err == nil && !info.IsDir() && info.Size() > 0 {
			srcPath = c
			break
		}
	}
	if srcPath == "" {
		return "", fmt.Errorf("prebuilt port-viewer binary not found (checked %s); run Port_Viewer/build.sh first", strings.Join(candidates, ", "))
	}

	in, err := os.Open(srcPath)
	if err != nil {
		return "", fmt.Errorf("open port-viewer binary %q: %w", srcPath, err)
	}
	defer in.Close()

	if err := os.MkdirAll(paths.BinDir(), 0o755); err != nil {
		return "", fmt.Errorf("create binary directory %q: %w", paths.BinDir(), err)
	}

	tmpPath := destPath + ".tmp"
	out, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o755)
	if err != nil {
		return "", fmt.Errorf("create temp port-viewer binary %q: %w", tmpPath, err)
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		_ = os.Remove(tmpPath)
		return "", fmt.Errorf("copy port-viewer binary: %w", err)
	}
	if err := out.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return "", fmt.Errorf("close port-viewer binary %q: %w", tmpPath, err)
	}
	if err := os.Chmod(tmpPath, 0o755); err != nil {
		_ = os.Remove(tmpPath)
		return "", fmt.Errorf("chmod port-viewer binary %q: %w", tmpPath, err)
	}
	if err := os.Rename(tmpPath, destPath); err != nil {
		_ = os.Remove(tmpPath)
		return "", fmt.Errorf("install port-viewer binary %q: %w", destPath, err)
	}
	clog.Info("Installed port-viewer binary from %s to %s (0755)", srcPath, destPath)
	return destPath, nil
}

// InstallPortViewer installs the prebuilt Port Viewer binary, writes its hardened
// systemd unit, enables and starts the service, and verifies both /healthz and /metrics.
func InstallPortViewer(ctx context.Context, sysInfo *detector.SystemInfo, opts InstallOptions, listenAddr string, logger *logging.Logger) (ComponentStatus, error) {
	rel := Versions.PortViewer
	clog := logger.WithComponent("port_viewer")
	addr := strings.TrimSpace(listenAddr)
	if addr == "" {
		addr = rel.ListenAddr
	}
	unitPath := filepath.Join(opts.Paths.SystemdDir, rel.ServiceName+".service")

	status := ComponentStatus{
		Name:        rel.Name,
		Version:     rel.Label,
		BinaryPath:  filepath.Join(opts.Paths.BinDir(), "port-viewer"),
		ConfigPath:  unitPath,
		ServiceName: rel.ServiceName,
		Endpoint:    addr,
	}

	clog.Info("Preparing %s %s installation (listen=%s)", rel.Name, rel.Label, addr)
	if sysInfo != nil {
		if sysInfo.ProcFS.HidePID != "" && sysInfo.ProcFS.HidePID != "0" && sysInfo.ProcFS.HidePID != "off" {
			clog.Warn("Port Viewer: /proc is mounted with hidepid=%s; cross-user process attribution requires CAP_SYS_PTRACE (or membership in the hidepid group). %s",
				sysInfo.ProcFS.HidePID, sysInfo.ProcFS.Notes)
		} else if sysInfo.ProcFS.Notes != "" {
			clog.Warn("Port Viewer process visibility note: %s", sysInfo.ProcFS.Notes)
		}
	}

	if sysInfo != nil && sysInfo.InitSystem != "systemd" && !opts.SkipServiceControl {
		return status, fmt.Errorf("init system %q is not supported yet (systemd is required)", sysInfo.InitSystem)
	}

	if err := EnsureBaseDirectories(opts.Paths, logger); err != nil {
		return status, err
	}

	if !opts.SkipServiceControl {
		if err := EnsureSystemUser(rel.ServiceAccount, logger); err != nil {
			return status, err
		}
	}

	targetArch := ""
	if sysInfo != nil {
		targetArch = sysInfo.Arch
	}
	if IsBinaryVersionInstalled(status.BinaryPath, rel.Version) {
		status.AlreadyExists = true
		clog.Info("%s %s already installed at %s; skipping copy", rel.Name, rel.Label, status.BinaryPath)
	} else {
		if _, err := InstallPortViewerBinary(opts.Paths, targetArch, logger); err != nil {
			return status, err
		}
	}

	unitContent := RenderPortViewerUnit(opts.Paths, addr)
	if _, _, _, err := WriteManagedFile(unitPath, unitContent, portViewerMarker, 0o644, opts.AllowConfigBackup, logger); err != nil {
		return status, err
	}

	if !opts.SkipServiceControl {
		if err := EnsureOwnership(status.BinaryPath, RootOwner, false, logger); err != nil {
			return status, err
		}
		if err := EnableAndStartSystemdService(rel.ServiceName+".service", true, logger); err != nil {
			return status, err
		}
		if err := VerifySystemdServiceActive(rel.ServiceName + ".service"); err != nil {
			return status, err
		}
		healthURL := fmt.Sprintf("http://%s/healthz", addr)
		if err := VerifyHTTPEndpoint(ctx, opts.HTTPClient, healthURL, "ok", logger); err != nil {
			return status, err
		}
		metricsURL := fmt.Sprintf("http://%s/metrics", addr)
		if err := VerifyHTTPEndpoint(ctx, opts.HTTPClient, metricsURL, "server_monitoring_port_viewer_scan_success", logger); err != nil {
			return status, err
		}
		status.Verified = true
		clog.Success("%s %s active and serving port metrics at %s", rel.Name, rel.Label, metricsURL)
	}

	return status, nil
}

// RenderPortViewerUnit renders the hardened systemd unit file for Port Viewer.
func RenderPortViewerUnit(paths Paths, listenAddr string) string {
	rel := Versions.PortViewer
	return fmt.Sprintf(`%s
[Unit]
Description=Server Monitoring Port Viewer (Active TCP/UDP ports)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=%s
Group=%s
ExecStart=%s
Restart=on-failure
RestartSec=5s
StandardOutput=journal
StandardError=journal
SyslogIdentifier=%s
%s

[Install]
WantedBy=multi-user.target
`, portViewerMarker, rel.ServiceAccount, rel.ServiceAccount, PortViewerExecCommand(paths, listenAddr), rel.ServiceName, strings.Join(PortViewerSecuritySettings(), "\n"))
}
