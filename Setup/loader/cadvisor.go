package loader

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"server-monitoring/setup/detector"
	"server-monitoring/setup/logging"
)

const cadvisorMarker = "# Managed by Server Monitoring Setup"

// CadvisorProfile selects the security posture for cAdvisor container monitoring.
type CadvisorProfile int

const (
	CadvisorProfileRestricted CadvisorProfile = iota
	CadvisorProfilePrivileged
)

// String returns the human-readable profile name.
func (p CadvisorProfile) String() string {
	switch p {
	case CadvisorProfilePrivileged:
		return "privileged"
	default:
		return "restricted"
	}
}

// CheckCadvisorSupport evaluates whether cAdvisor container monitoring can run safely
// on the detected host environment.
func CheckCadvisorSupport(info *detector.SystemInfo) (supported bool, runtimeName string, reason string) {
	if info == nil {
		return false, "", "system detection information unavailable"
	}
	if !info.Containers.HasRunningRuntime() {
		if info.Containers.DockerInstalled || info.Containers.PodmanInstalled {
			return false, "", "container runtime binary is installed, but neither Docker nor Podman is currently running/accessible"
		}
		return false, "", "neither Docker nor Podman container runtime is installed or running"
	}
	if info.CgroupsVersion == "" || info.CgroupsVersion == "unavailable" {
		return false, "", "cgroups filesystem (/sys/fs/cgroup) is unavailable"
	}
	if !info.HostPaths.SysReadable {
		return false, "", "host /sys directory is not readable"
	}
	if info.Containers.PreferredRuntime == "docker" {
		ds := info.Containers.DockerSocket
		if ds.Path != "" && (!ds.Exists || !ds.IsUnixSocket || !ds.Accessible) {
			if ds.Reason != "" {
				return false, "docker", ds.Reason
			}
			return false, "docker", "Docker socket is not safely accessible"
		}
		if !info.HostPaths.VarRunReadable && info.Containers.DockerSocketPath == "" && ds.Path == "" {
			return false, "", "host Docker socket /var/run/docker.sock is not accessible"
		}
	}
	return true, info.Containers.PreferredRuntime, ""
}

// CadvisorMounts returns the host bind mounts for the selected cAdvisor security profile.
func CadvisorMounts(info *detector.SystemInfo, runtimeName string, profile CadvisorProfile) []string {
	mounts := []string{
		"/:/rootfs:ro",
		"/sys:/sys:ro",
		"/sys/fs/cgroup:/sys/fs/cgroup:ro",
	}

	if info != nil {
		if runtimeName == "docker" {
			// Restricted profile NEVER mounts the Docker socket directly into cAdvisor;
			// it uses the isolated read-only Docker API proxy over an internal network.
			if profile == CadvisorProfilePrivileged {
				if info.Containers.DockerSocketPath != "" {
					mounts = append(mounts, info.Containers.DockerSocketPath+":"+info.Containers.DockerSocketPath+":ro")
				} else {
					mounts = append(mounts, "/var/run:/var/run:ro")
				}
			}
			if info.Containers.DockerStorageDir != "" {
				mounts = append(mounts, info.Containers.DockerStorageDir+":"+info.Containers.DockerStorageDir+":ro")
			}
		} else if runtimeName == "podman" {
			if profile == CadvisorProfilePrivileged && info.Containers.PodmanSocketPath != "" {
				mounts = append(mounts, info.Containers.PodmanSocketPath+":"+info.Containers.PodmanSocketPath+":ro")
			}
			if info.Containers.PodmanStorageDir != "" {
				mounts = append(mounts, info.Containers.PodmanStorageDir+":"+info.Containers.PodmanStorageDir+":ro")
			}
		}
		if info.HostPaths.DevDiskPresent {
			mounts = append(mounts, "/dev/disk:/dev/disk:ro")
		}
	} else if profile == CadvisorProfilePrivileged {
		mounts = append(mounts, "/var/run:/var/run:ro")
	}

	return mounts
}

// CadvisorSecurityNotes documents the active security posture and limitations for the profile.
func CadvisorSecurityNotes(profile CadvisorProfile, runtimeName string) []string {
	if profile == CadvisorProfilePrivileged {
		return []string{
			"ADVANCED PRIVILEGED PROFILE: --privileged enabled (full host device/kernel access inside container)",
			"--device=/dev/kmsg (when present) for kernel OOM/event metrics",
			"direct container runtime socket mount (:ro does NOT make Docker API operations read-only)",
			"--publish=127.0.0.1:8080:8080 (bound strictly to localhost)",
		}
	}
	notes := []string{
		"Restricted profile: --cap-drop=ALL, --security-opt=no-new-privileges:true, --read-only, --tmpfs /tmp:rw,noexec,nosuid,size=64m",
		"resource limits: --cpus=0.5 --memory=256m; no host PID or host network namespace",
		"no direct Docker socket mount; all host mounts are read-only (:ro)",
		"--publish=127.0.0.1:8080:8080 (bound strictly to localhost)",
	}
	if runtimeName == "docker" {
		notes = append(notes, fmt.Sprintf("Docker API access: via %s on internal-only network %s (GET/HEAD allowlist, Config.Env redacted)",
			DockerProxyServiceName, CadvisorInternalNetwork))
	}
	return notes
}

// CadvisorExecCommand returns the exact container run command executed by systemd.
func CadvisorExecCommand(runtimeBin string, info *detector.SystemInfo, runtimeName string, profile CadvisorProfile) string {
	rel := Versions.Cadvisor
	args := []string{
		runtimeBin, "run", "--rm",
		"--name", rel.ServiceName,
		"--publish", rel.ListenAddr + ":8080",
	}

	if profile == CadvisorProfilePrivileged {
		args = append(args, "--privileged")
		if info != nil && info.HostPaths.DevKmsgPresent {
			args = append(args, "--device", "/dev/kmsg")
		}
	} else {
		args = append(args,
			"--cap-drop", "ALL",
			"--security-opt", "no-new-privileges:true",
			"--read-only",
			"--tmpfs", "/tmp:rw,noexec,nosuid,size=64m",
			"--cpus", "0.5",
			"--memory", "256m",
		)
		if runtimeName == "docker" {
			args = append(args, "--network", CadvisorInternalNetwork)
		}
	}

	for _, m := range CadvisorMounts(info, runtimeName, profile) {
		args = append(args, "--volume", m)
	}
	if runtimeName == "podman" {
		args = append(args, "--security-opt", "label=disable")
	}
	args = append(args, rel.ImageRef)
	if profile == CadvisorProfileRestricted && runtimeName == "docker" {
		args = append(args, fmt.Sprintf("-docker=tcp://%s:2375", DockerProxyServiceName))
	}
	return strings.Join(args, " ")
}

// InstallDockerProxyBinary locates the compiled docker-proxy binary and installs it
// into opts.Paths.BinDir() with root:root 0755 permissions.
func InstallDockerProxyBinary(paths Paths, logger *logging.Logger) (string, error) {
	clog := logger.WithComponent("docker_proxy")
	destPath := filepath.Join(paths.BinDir(), "docker-proxy")

	var candidates []string
	if exe, err := os.Executable(); err == nil {
		candidates = append(candidates, filepath.Join(filepath.Dir(exe), "docker-proxy"))
	}
	candidates = append(candidates, filepath.Join("bin", "docker-proxy"), filepath.Join("Setup", "bin", "docker-proxy"))

	var srcPath string
	for _, c := range candidates {
		info, err := os.Stat(c)
		if err == nil && !info.IsDir() && info.Size() > 0 {
			srcPath = c
			break
		}
	}
	if srcPath == "" {
		return "", fmt.Errorf("compiled docker-proxy binary not found (checked %s); run build.sh first", strings.Join(candidates, ", "))
	}

	in, err := os.Open(srcPath)
	if err != nil {
		return "", fmt.Errorf("open docker-proxy binary %q: %w", srcPath, err)
	}
	defer in.Close()

	tmpPath := destPath + ".tmp"
	out, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o755)
	if err != nil {
		return "", fmt.Errorf("create temp proxy binary %q: %w", tmpPath, err)
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		_ = os.Remove(tmpPath)
		return "", fmt.Errorf("copy docker-proxy binary: %w", err)
	}
	if err := out.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return "", fmt.Errorf("close proxy binary %q: %w", tmpPath, err)
	}
	if err := os.Chmod(tmpPath, 0o755); err != nil {
		_ = os.Remove(tmpPath)
		return "", fmt.Errorf("chmod proxy binary %q: %w", tmpPath, err)
	}
	if err := os.Rename(tmpPath, destPath); err != nil {
		_ = os.Remove(tmpPath)
		return "", fmt.Errorf("install proxy binary %q: %w", destPath, err)
	}
	clog.Info("Installed docker-proxy binary from %s to %s (0755)", srcPath, destPath)
	return destPath, nil
}

// InstallDockerProxy deploys the restricted Docker API proxy binary, pinned distroless
// image, internal-only network, and systemd service.
func InstallDockerProxy(ctx context.Context, sysInfo *detector.SystemInfo, opts InstallOptions, logger *logging.Logger) (ComponentStatus, error) {
	clog := logger.WithComponent("docker_proxy")
	unitPath := filepath.Join(opts.Paths.SystemdDir, DockerProxyServiceName+".service")
	status := ComponentStatus{
		Name:        "Docker API Proxy",
		Version:     "pinned (" + DockerProxyImageDigest[:19] + "...)",
		BinaryPath:  filepath.Join(opts.Paths.BinDir(), "docker-proxy"),
		ConfigPath:  unitPath,
		ServiceName: DockerProxyServiceName,
		Endpoint:    fmt.Sprintf("tcp://%s:2375 (internal network %s)", DockerProxyServiceName, CadvisorInternalNetwork),
	}

	runtimeBin, err := exec.LookPath("docker")
	if err != nil {
		return status, fmt.Errorf("locate docker binary for proxy: %w", err)
	}

	binPath, err := InstallDockerProxyBinary(opts.Paths, logger)
	if err != nil {
		return status, err
	}
	if !opts.SkipServiceControl {
		if err := EnsureOwnership(binPath, RootOwner, false, logger); err != nil {
			return status, err
		}
	}

	if _, inspectErr := exec.CommandContext(ctx, runtimeBin, "image", "inspect", DockerProxyImageRef).CombinedOutput(); inspectErr == nil {
		status.AlreadyExists = true
		clog.Info("Pinned proxy image already present locally: %s", DockerProxyImageRef)
	} else {
		clog.Info("Pulling pinned proxy image: %s", DockerProxyImageRef)
		out, pullErr := RunCommandStreamed(ctx, clog, runtimeBin, "pull", DockerProxyImageRef)
		if pullErr != nil {
			return status, fmt.Errorf("pull proxy image %s: %w (%s)", DockerProxyImageRef, pullErr, strings.TrimSpace(out))
		}
		clog.Success("Pulled and verified digest for %s", DockerProxyImageRef)
	}

	if !opts.SkipServiceControl {
		if _, netErr := exec.CommandContext(ctx, runtimeBin, "network", "inspect", CadvisorInternalNetwork).CombinedOutput(); netErr != nil {
			if _, createErr := RunCommandStreamed(ctx, clog, runtimeBin, "network", "create", "--internal", CadvisorInternalNetwork); createErr != nil {
				return status, fmt.Errorf("create internal docker network %s: %w", CadvisorInternalNetwork, createErr)
			}
			clog.Info("Created internal-only Docker network: %s", CadvisorInternalNetwork)
		} else {
			clog.Info("Internal Docker network already exists: %s", CadvisorInternalNetwork)
		}
	}

	proxyUnit := RenderDockerProxyUnit(runtimeBin, sysInfo, opts.Paths)
	if _, _, _, err := WriteManagedFile(unitPath, proxyUnit, cadvisorMarker, 0o644, opts.AllowConfigBackup, logger); err != nil {
		return status, err
	}

	if !opts.SkipServiceControl {
		if err := EnableAndStartSystemdService(DockerProxyServiceName+".service", true, logger); err != nil {
			return status, err
		}
		if err := VerifySystemdServiceActive(DockerProxyServiceName + ".service"); err != nil {
			return status, err
		}
		status.Verified = true
		clog.Success("Docker API Proxy active and healthy on internal network %s", CadvisorInternalNetwork)
	}

	return status, nil
}

// InstallCadvisor pulls the pinned official cAdvisor container image, writes systemd
// unit, starts service, and verifies /metrics on localhost.
func InstallCadvisor(ctx context.Context, sysInfo *detector.SystemInfo, opts InstallOptions, logger *logging.Logger) (ComponentStatus, error) {
	rel := Versions.Cadvisor
	clog := logger.WithComponent("cadvisor")
	unitPath := filepath.Join(opts.Paths.SystemdDir, rel.ServiceName+".service")
	profile := opts.CadvisorProfile

	status := ComponentStatus{
		Name:        rel.Name,
		Version:     rel.Label,
		BinaryPath:  rel.ImageRef,
		ConfigPath:  unitPath,
		ServiceName: rel.ServiceName,
		Endpoint:    rel.ListenAddr,
	}

	supported, runtimeName, reason := CheckCadvisorSupport(sysInfo)
	if !supported {
		return status, fmt.Errorf("container monitoring prerequisites not met: %s", reason)
	}
	if sysInfo.InitSystem != "systemd" && !opts.SkipServiceControl {
		return status, fmt.Errorf("init system %q is not supported yet (systemd is required)", sysInfo.InitSystem)
	}

	runtimeBin, err := exec.LookPath(runtimeName)
	if err != nil {
		return status, fmt.Errorf("locate %s binary: %w", runtimeName, err)
	}

	clog.Info("Preparing %s %s installation (profile=%s, runtime=%s)", rel.Name, rel.Label, profile.String(), runtimeName)
	if err := EnsureBaseDirectories(opts.Paths, logger); err != nil {
		return status, err
	}

	if _, inspectErr := exec.CommandContext(ctx, runtimeBin, "image", "inspect", rel.ImageRef).CombinedOutput(); inspectErr == nil {
		status.AlreadyExists = true
		clog.Info("Pinned cAdvisor image already present locally: %s", rel.ImageRef)
	} else {
		clog.Info("Pulling pinned cAdvisor image: %s", rel.ImageRef)
		out, pullErr := RunCommandStreamed(ctx, clog, runtimeBin, "pull", rel.ImageRef)
		if pullErr != nil {
			return status, fmt.Errorf("pull cAdvisor image %s: %w (%s)", rel.ImageRef, pullErr, strings.TrimSpace(out))
		}
		clog.Success("Pulled and verified digest for %s", rel.ImageRef)
	}

	unitContent := RenderCadvisorUnit(runtimeBin, sysInfo, runtimeName, profile)
	if _, _, _, err := WriteManagedFile(unitPath, unitContent, cadvisorMarker, 0o644, opts.AllowConfigBackup, logger); err != nil {
		return status, err
	}

	if !opts.SkipServiceControl {
		if err := EnableAndStartSystemdService(rel.ServiceName+".service", true, logger); err != nil {
			return status, err
		}
		if err := VerifySystemdServiceActive(rel.ServiceName + ".service"); err != nil {
			return status, err
		}
		metricsURL := fmt.Sprintf("http://%s/metrics", rel.ListenAddr)
		if err := VerifyHTTPEndpoint(ctx, opts.HTTPClient, metricsURL, "container_", logger); err != nil {
			return status, err
		}
		status.Verified = true
		clog.Success("%s %s (%s) active and serving container metrics at %s", rel.Name, rel.Label, profile.String(), metricsURL)
	}

	return status, nil
}

// formatSystemdExecStart formats an argv slice for a systemd ExecStart= directive,
// double-quoting any argument containing whitespace, quotes, or backslashes.
func formatSystemdExecStart(args []string) string {
	quoted := make([]string, len(args))
	for i, arg := range args {
		quoted[i] = quoteSystemdArg(arg)
	}
	return strings.Join(quoted, " ")
}

func quoteSystemdArg(arg string) string {
	if arg != "" && !strings.ContainsAny(arg, " \t\n\r\"'\\") {
		return arg
	}
	var b strings.Builder
	b.WriteByte('"')
	for i := 0; i < len(arg); i++ {
		c := arg[i]
		if c == '\\' || c == '"' {
			b.WriteByte('\\')
		}
		b.WriteByte(c)
	}
	b.WriteByte('"')
	return b.String()
}

const (
	dockerProxyContainerBin    = "/usr/local/bin/docker-proxy"
	dockerProxyStartTimeoutSec = 60
)

// RenderDockerProxyUnit renders the systemd unit for the restricted read-only Docker API proxy.
func RenderDockerProxyUnit(runtimeBin string, info *detector.SystemInfo, paths Paths) string {
	sock := "/var/run/docker.sock"
	userFlag := "65532:65532"
	var groupAddArgs []string
	if info != nil {
		ds := info.Containers.DockerSocket
		if ds.Path != "" {
			sock = ds.Path
		} else if info.Containers.DockerSocketPath != "" {
			sock = info.Containers.DockerSocketPath
		}
		switch ds.AccessMethod {
		case "group-gid":
			if ds.OwnerKnown {
				groupAddArgs = []string{"--group-add", fmt.Sprintf("%d", ds.OwnerGID)}
			}
		case "owner-uid":
			if ds.OwnerKnown {
				userFlag = fmt.Sprintf("%d:%d", ds.OwnerUID, ds.OwnerGID)
			}
		}
	}
	proxyBin := filepath.Join(paths.BinDir(), "docker-proxy")
	args := []string{
		runtimeBin, "run", "--rm",
		"--name", DockerProxyServiceName,
		"--network", CadvisorInternalNetwork,
		"--user", userFlag,
	}
	args = append(args, groupAddArgs...)
	args = append(args,
		"--cap-drop", "ALL",
		"--security-opt", "no-new-privileges:true",
		"--read-only",
		"--cpus", "0.1",
		"--memory", "64m",
		"--volume", sock+":/var/run/docker.sock:ro",
		"--volume", proxyBin+":"+dockerProxyContainerBin+":ro",
		DockerProxyImageRef,
		dockerProxyContainerBin, "--listen=:2375", "--socket=/var/run/docker.sock",
	)
	execCmd := formatSystemdExecStart(args)

	// Host-side readiness loop: directly executes the proxy binary inside the
	// Distroless container (no /bin/sh inside the container, no Docker HEALTHCHECK).
	// Uses a wall-clock deadline and per-command timeout so slow daemon calls fail
	// cleanly before systemd hits TimeoutStartSec.
	readinessBudgetSec := dockerProxyStartTimeoutSec - 10
	readinessScript := fmt.Sprintf(
		`deadline=$(( $(date +%%s) + %d )); seen=0; attempt=0; `+
			`while [ "$(date +%%s)" -lt "$deadline" ]; do attempt=$((attempt+1)); `+
			`if state=$(timeout 5 "%s" inspect -f "{{.State.Status}}" "%s" 2>/dev/null); then `+
			`seen=1; `+
			`if [ "$state" = "exited" ] || [ "$state" = "dead" ]; then echo "docker-proxy container entered state=$state" >&2; exit 1; fi; `+
			`if [ "$state" = "running" ] && out=$(timeout 5 "%s" exec "%s" "%s" --healthcheck 2>&1); then echo "docker-proxy ready after $attempt attempt(s)"; exit 0; fi; `+
			`elif [ "$seen" -eq 1 ]; then `+
			`echo "docker-proxy container disappeared during startup" >&2; exit 1; `+
			`fi; `+
			`sleep 1; done; `+
			`echo "docker-proxy readiness check timed out after ${attempt} attempt(s) (%ds budget): ${out:-container not running}" >&2; exit 1`,
		readinessBudgetSec,
		escapeDoubleQuote(runtimeBin), escapeDoubleQuote(DockerProxyServiceName),
		escapeDoubleQuote(runtimeBin), escapeDoubleQuote(DockerProxyServiceName), escapeDoubleQuote(dockerProxyContainerBin),
		readinessBudgetSec,
	)

	return fmt.Sprintf(`%s
[Unit]
Description=Server Monitoring Restricted Docker API Proxy
After=network-online.target docker.service
Requires=docker.service
Wants=network-online.target
StartLimitIntervalSec=60
StartLimitBurst=5

[Service]
Type=simple
TimeoutStartSec=%d
TimeoutStopSec=15
ExecStartPre=-%s rm -f %s
ExecStart=%s
ExecStartPost=/bin/sh -c '%s'
ExecStop=%s stop -t 10 %s
ExecStopPost=-%s rm -f %s
Restart=on-failure
RestartSec=5s
StandardOutput=journal
StandardError=journal
SyslogIdentifier=%s

[Install]
WantedBy=multi-user.target
`, cadvisorMarker, dockerProxyStartTimeoutSec, runtimeBin, DockerProxyServiceName, execCmd, readinessScript, runtimeBin, DockerProxyServiceName, runtimeBin, DockerProxyServiceName, DockerProxyServiceName)
}

func escapeDoubleQuote(s string) string {
	r := strings.NewReplacer(
		`\`, `\\`,
		`"`, `\"`,
		`$`, `\$`,
		"`", "\\`",
		`'`, `'\''`,
	)
	return r.Replace(s)
}

// RenderCadvisorUnit renders the systemd service unit managing the pinned cAdvisor container.
func RenderCadvisorUnit(runtimeBin string, info *detector.SystemInfo, runtimeName string, profile CadvisorProfile) string {
	rel := Versions.Cadvisor
	afterLine := "After=network-online.target"
	bindsLine := ""
	if runtimeName == "docker" {
		if profile == CadvisorProfileRestricted {
			afterLine = "After=network-online.target docker.service " + DockerProxyServiceName + ".service"
			bindsLine = "BindsTo=docker.service " + DockerProxyServiceName + ".service\n"
		} else {
			afterLine = "After=network-online.target docker.service"
			bindsLine = "BindsTo=docker.service\n"
		}
	}
	execCmd := CadvisorExecCommand(runtimeBin, info, runtimeName, profile)
	return fmt.Sprintf(`%s
[Unit]
Description=Server Monitoring cAdvisor Container Collector (%s)
Documentation=%s
%s
%sWants=network-online.target
StartLimitIntervalSec=60
StartLimitBurst=5

[Service]
Type=simple
TimeoutStartSec=120
TimeoutStopSec=20
ExecStartPre=-%s rm -f %s
ExecStart=%s
ExecStop=%s stop -t 10 %s
ExecStopPost=-%s rm -f %s
Restart=on-failure
RestartSec=5s
StandardOutput=journal
StandardError=journal
SyslogIdentifier=%s

[Install]
WantedBy=multi-user.target
`, cadvisorMarker, profile.String(), rel.UpstreamSource, afterLine, bindsLine,
		runtimeBin, rel.ServiceName, execCmd, runtimeBin, rel.ServiceName, runtimeBin, rel.ServiceName, rel.ServiceName)
}
