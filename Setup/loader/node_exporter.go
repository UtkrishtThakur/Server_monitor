package loader

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"

	"server-monitoring/setup/detector"
	"server-monitoring/setup/logging"
)

const nodeExporterMarker = "# Managed by Server Monitoring Setup"

// Backwards-compatible constants backed by the central Versions configuration.
var (
	NodeExporterVersion     = Versions.NodeExporter.Version
	NodeExporterListenAddr  = Versions.NodeExporter.ListenAddr
	NodeExporterServiceName = Versions.NodeExporter.ServiceName
)

// InstallNodeExporter downloads (if not already installed at the pinned version),
// verifies via SHA256, installs, configures, and starts Node Exporter on localhost.
func InstallNodeExporter(ctx context.Context, sysInfo *detector.SystemInfo, opts InstallOptions, logger *logging.Logger) (ComponentStatus, error) {
	rel := Versions.NodeExporter
	clog := logger.WithComponent("node_exporter")
	status := ComponentStatus{
		Name:        rel.Name,
		Version:     rel.Label,
		BinaryPath:  filepath.Join(opts.Paths.BinDir(), "node_exporter"),
		ConfigPath:  filepath.Join(opts.Paths.ConfigDir, "node_exporter", "flags.env"),
		ServiceName: rel.ServiceName,
		Endpoint:    rel.ListenAddr,
	}

	clog.Info("Preparing %s %s installation (source: %s)", rel.Name, rel.Label, rel.UpstreamSource)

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
		if err := InstallBinaryArchive(ctx, "node_exporter", rel, "node_exporter", sysInfo.Arch, []string{"node_exporter"}, opts, logger); err != nil {
			return status, err
		}
	}

	envContent := RenderNodeExporterEnv()
	if _, _, _, err := WriteManagedFile(status.ConfigPath, envContent, nodeExporterMarker, 0o644, opts.AllowConfigBackup, logger); err != nil {
		return status, err
	}

	unitPath := filepath.Join(opts.Paths.SystemdDir, rel.ServiceName+".service")
	unitContent := RenderNodeExporterUnit(opts.Paths, status.ConfigPath)
	if _, _, _, err := WriteManagedFile(unitPath, unitContent, nodeExporterMarker, 0o644, opts.AllowConfigBackup, logger); err != nil {
		return status, err
	}

	if !opts.SkipServiceControl {
		if err := EnsureOwnership(status.BinaryPath, RootOwner, false, logger); err != nil {
			return status, err
		}
		if err := EnsureOwnership(filepath.Dir(status.ConfigPath), RootOwner, true, logger); err != nil {
			return status, err
		}
		if err := EnableAndStartSystemdService(rel.ServiceName+".service", true, logger); err != nil {
			return status, err
		}
		if err := VerifySystemdServiceActive(rel.ServiceName + ".service"); err != nil {
			return status, err
		}
		metricsURL := fmt.Sprintf("http://%s/metrics", rel.ListenAddr)
		if err := VerifyHTTPEndpoint(ctx, opts.HTTPClient, metricsURL, "node_", logger); err != nil {
			return status, err
		}
		status.Verified = true
		clog.Success("%s %s active and serving metrics at %s", rel.Name, rel.Label, metricsURL)
	}

	return status, nil
}

// NodeExporterExecCommand returns the exact systemd ExecStart command and resolved flags from flags.env.
func NodeExporterExecCommand(paths Paths) string {
	return fmt.Sprintf("%s/node_exporter $NODE_EXPORTER_ARGS (from flags.env: --web.listen-address=%s)",
		paths.BinDir(), Versions.NodeExporter.ListenAddr)
}

// NodeExporterSecuritySettings returns the systemd hardening directives applied to Node Exporter.
func NodeExporterSecuritySettings() []string {
	return []string{
		"NoNewPrivileges=true",
		"ProtectSystem=strict",
		"ProtectHome=read-only",
		"PrivateTmp=true",
	}
}

// RenderNodeExporterEnv produces the environment configuration file for Node Exporter.
func RenderNodeExporterEnv() string {
	return fmt.Sprintf(`%s
# Node Exporter runtime arguments (bound to localhost by default).
NODE_EXPORTER_ARGS="--web.listen-address=%s"
`, nodeExporterMarker, Versions.NodeExporter.ListenAddr)
}

// RenderNodeExporterUnit renders the systemd unit file for Node Exporter.
func RenderNodeExporterUnit(paths Paths, envFile string) string {
	rel := Versions.NodeExporter
	return fmt.Sprintf(`%s
[Unit]
Description=Server Monitoring Node Exporter
Documentation=https://github.com/prometheus/node_exporter
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=%s
Group=%s
EnvironmentFile=%s
ExecStart=%s/node_exporter $NODE_EXPORTER_ARGS
Restart=on-failure
RestartSec=5s
StandardOutput=journal
StandardError=journal
SyslogIdentifier=%s
%s

[Install]
WantedBy=multi-user.target
`, nodeExporterMarker, rel.ServiceAccount, rel.ServiceAccount, envFile, paths.BinDir(), rel.ServiceName, strings.Join(NodeExporterSecuritySettings(), "\n"))
}
