package loader

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"

	"server-monitoring/setup/detector"
	"server-monitoring/setup/logging"
)

const processExporterMarker = "# Managed by Server Monitoring Setup"

// ProcessExporterExecCommand returns the exact command and arguments executed by systemd.
func ProcessExporterExecCommand(paths Paths, configPath string) string {
	return fmt.Sprintf("%s/process-exporter --config.path=%s --web.listen-address=%s",
		paths.BinDir(), configPath, Versions.ProcessExporter.ListenAddr)
}

// ProcessExporterSecuritySettings returns the systemd hardening directives applied to Process Exporter.
func ProcessExporterSecuritySettings() []string {
	return []string{
		"NoNewPrivileges=true",
		"ProtectSystem=strict",
		"ProtectHome=read-only",
		"PrivateTmp=true",
	}
}

// InstallProcessExporter downloads (if not already installed at the pinned version),
// verifies via SHA256, installs, configures grouping rules, and starts Process Exporter on localhost.
func InstallProcessExporter(ctx context.Context, sysInfo *detector.SystemInfo, opts InstallOptions, logger *logging.Logger) (ComponentStatus, error) {
	rel := Versions.ProcessExporter
	clog := logger.WithComponent("process_exporter")
	configPath := filepath.Join(opts.Paths.ConfigDir, "process_exporter", "process-exporter.yml")

	status := ComponentStatus{
		Name:        rel.Name,
		Version:     rel.Label,
		BinaryPath:  filepath.Join(opts.Paths.BinDir(), "process-exporter"),
		ConfigPath:  configPath,
		ServiceName: rel.ServiceName,
		Endpoint:    rel.ListenAddr,
	}

	clog.Info("Preparing %s %s installation (source: %s)", rel.Name, rel.Label, rel.UpstreamSource)
	if sysInfo != nil && sysInfo.ProcFS.Notes != "" {
		clog.Warn("Process visibility note: %s", sysInfo.ProcFS.Notes)
	}

	if sysInfo.InitSystem != "systemd" && !opts.SkipServiceControl {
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

	if IsBinaryVersionInstalled(status.BinaryPath, rel.Version) {
		status.AlreadyExists = true
		clog.Info("%s %s already installed at %s; skipping download", rel.Name, rel.Label, status.BinaryPath)
	} else {
		if err := InstallBinaryArchive(ctx, "process_exporter", rel, "process-exporter", sysInfo.Arch, []string{"process-exporter"}, opts, logger); err != nil {
			return status, err
		}
	}

	cfgContent := RenderProcessExporterConfig()
	if _, _, _, err := WriteManagedFile(configPath, cfgContent, processExporterMarker, 0o644, opts.AllowConfigBackup, logger); err != nil {
		return status, err
	}

	unitPath := filepath.Join(opts.Paths.SystemdDir, rel.ServiceName+".service")
	unitContent := RenderProcessExporterUnit(opts.Paths, configPath)
	if _, _, _, err := WriteManagedFile(unitPath, unitContent, processExporterMarker, 0o644, opts.AllowConfigBackup, logger); err != nil {
		return status, err
	}

	if !opts.SkipServiceControl {
		if err := EnsureOwnership(status.BinaryPath, RootOwner, false, logger); err != nil {
			return status, err
		}
		if err := EnsureOwnership(filepath.Dir(configPath), RootOwner, true, logger); err != nil {
			return status, err
		}
		if err := EnableAndStartSystemdService(rel.ServiceName+".service", true, logger); err != nil {
			return status, err
		}
		if err := VerifySystemdServiceActive(rel.ServiceName + ".service"); err != nil {
			return status, err
		}
		metricsURL := fmt.Sprintf("http://%s/metrics", rel.ListenAddr)
		if err := VerifyHTTPEndpoint(ctx, opts.HTTPClient, metricsURL, "namedprocess_namegroup_", logger); err != nil {
			return status, err
		}
		status.Verified = true
		clog.Success("%s %s active and serving process metrics at %s", rel.Name, rel.Label, metricsURL)
	}

	return status, nil
}

// RenderProcessExporterConfig generates bounded process grouping rules using {{.Comm}}
// so metric cardinality remains controlled while covering key system and runtime processes.
func RenderProcessExporterConfig() string {
	return fmt.Sprintf(`%s
# Process Exporter grouping rules.
# Groups processes by short executable name ({{.Comm}}, max 15 chars) to prevent
# unbounded metric label cardinality from per-PID or full command-line arguments.
process_names:
  - name: "{{.Comm}}"
    cmdline:
      - '.+'
`, processExporterMarker)
}

// RenderProcessExporterUnit renders the systemd service unit for Process Exporter.
func RenderProcessExporterUnit(paths Paths, configPath string) string {
	rel := Versions.ProcessExporter
	return fmt.Sprintf(`%s
[Unit]
Description=Server Monitoring Process Exporter
Documentation=https://github.com/ncabatoff/process-exporter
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
`, processExporterMarker, rel.ServiceAccount, rel.ServiceAccount, ProcessExporterExecCommand(paths, configPath), rel.ServiceName, strings.Join(ProcessExporterSecuritySettings(), "\n"))
}
