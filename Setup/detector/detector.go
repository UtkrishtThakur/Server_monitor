package detector

import (
	"bufio"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// SystemInfo holds structured host environment details discovered by the detector.
// Fields with *Known booleans explicitly distinguish unavailable metrics from zero.
type SystemInfo struct {
	Hostname          string
	OS                string
	DistroID          string
	DistroName        string
	DistroVersion     string
	DistroPretty      string
	Arch              string
	RawArch           string
	KernelVersion     string
	CPUCores          int
	CPUCoresKnown     bool
	TotalRAMBytes     uint64
	TotalRAMKnown     bool
	InitSystem        string
	CgroupsVersion    string
	Containers        ContainerRuntimeInfo
	ProcFS            ProcFSInfo
	HostPaths         HostPathAvailability
	Filesystems       []FilesystemInfo
	FilesystemsKnown  bool
	DetectionWarnings []string
}

// ContainerRuntimeInfo describes installed and accessible container runtimes.
type ContainerRuntimeInfo struct {
	DockerInstalled     bool
	DockerDaemonRunning bool
	DockerVersion       string
	DockerSocketPath    string
	DockerStorageDir    string
	PodmanInstalled     bool
	PodmanDaemonRunning bool
	PodmanVersion       string
	PodmanSocketPath    string
	PodmanStorageDir    string
	PreferredRuntime    string
	Summary             string
}

// HasRunningRuntime reports whether at least one container runtime is operational.
func (c ContainerRuntimeInfo) HasRunningRuntime() bool {
	return c.DockerDaemonRunning || c.PodmanDaemonRunning
}

// ProcFSInfo reports /proc visibility constraints relevant to unprivileged process monitoring.
type ProcFSInfo struct {
	Mounted             bool
	HidePID             string
	UnprivilegedLimited bool
	Notes               string
}

// HostPathAvailability records kernel/host paths needed by container and process collectors.
type HostPathAvailability struct {
	SysReadable    bool
	VarRunReadable bool
	DevDiskPresent bool
	DevKmsgPresent bool
}

// FilesystemInfo describes a relevant mounted filesystem and its capacity if readable.
type FilesystemInfo struct {
	Device         string
	MountPoint     string
	FSType         string
	TotalBytes     uint64
	AvailableBytes uint64
	SizeKnown      bool
}

type probeConfig struct {
	osReleasePaths   []string
	osTypePath       string
	osReleaseProc    string
	cpuInfoPath      string
	memInfoPath      string
	pid1CommPath     string
	pid1IOPath       string
	systemdDir       string
	openrcDirs       []string
	cgroupRoot       string
	mountsPath       string
	dockerSocketPath string
	dockerStorageDir string
	podmanSocketDirs []string
	podmanStorageDir string
	sysPath          string
	varRunPath       string
	devDiskPath      string
	devKmsgPath      string
	hostnameFunc     func() (string, error)
	statfsFunc       func(string) (uint64, uint64, error)
	lookPathFunc     func(string) (string, error)
	runCmdFunc       func(name string, args ...string) (string, error)
	statFunc         func(string) (os.FileInfo, error)
}

func defaultProbeConfig() probeConfig {
	podmanSockets := []string{"/run/podman/podman.sock"}
	if xdg := os.Getenv("XDG_RUNTIME_DIR"); xdg != "" {
		podmanSockets = append(podmanSockets, filepath.Join(xdg, "podman", "podman.sock"))
	}
	return probeConfig{
		osReleasePaths:   []string{"/etc/os-release", "/usr/lib/os-release"},
		osTypePath:       "/proc/sys/kernel/ostype",
		osReleaseProc:    "/proc/sys/kernel/osrelease",
		cpuInfoPath:      "/proc/cpuinfo",
		memInfoPath:      "/proc/meminfo",
		pid1CommPath:     "/proc/1/comm",
		pid1IOPath:       "/proc/1/io",
		systemdDir:       "/run/systemd/system",
		openrcDirs:       []string{"/run/openrc", "/sbin/openrc"},
		cgroupRoot:       "/sys/fs/cgroup",
		mountsPath:       "/proc/mounts",
		dockerSocketPath: "/var/run/docker.sock",
		dockerStorageDir: "/var/lib/docker",
		podmanSocketDirs: podmanSockets,
		podmanStorageDir: "/var/lib/containers",
		sysPath:          "/sys",
		varRunPath:       "/var/run",
		devDiskPath:      "/dev/disk",
		devKmsgPath:      "/dev/kmsg",
		hostnameFunc:     os.Hostname,
		statfsFunc:       statfsCapacity,
		lookPathFunc:     exec.LookPath,
		runCmdFunc:       runShortCommand,
		statFunc:         os.Stat,
	}
}

// Detect inspects the local Linux host using read-only system interfaces and
// returns structured environment information.
func Detect() (*SystemInfo, error) {
	return detectWithConfig(defaultProbeConfig())
}

func detectWithConfig(cfg probeConfig) (*SystemInfo, error) {
	info := &SystemInfo{
		Hostname:       "unknown",
		OS:             "unknown",
		DistroID:       "unknown",
		DistroName:     "unknown",
		DistroVersion:  "unknown",
		DistroPretty:   "unknown",
		Arch:           normalizeArch(runtime.GOARCH),
		RawArch:        runtime.GOARCH,
		KernelVersion:  "unknown",
		InitSystem:     "unknown",
		CgroupsVersion: "unavailable",
	}

	if cfg.hostnameFunc != nil {
		if h, err := cfg.hostnameFunc(); err == nil && strings.TrimSpace(h) != "" {
			info.Hostname = strings.TrimSpace(h)
		}
	}

	info.OS = detectOS(cfg)
	detectDistro(cfg, info)
	detectArchitecture(cfg, info)
	detectKernel(cfg, info)
	detectCPUCores(cfg, info)
	detectTotalRAM(cfg, info)
	info.InitSystem = detectInitSystem(cfg)
	info.CgroupsVersion = detectCgroupsVersion(cfg)
	info.Containers = detectContainerRuntimes(cfg, info)
	info.HostPaths = detectHostPaths(cfg)
	info.ProcFS = detectProcFS(cfg)
	detectFilesystems(cfg, info)

	return info, nil
}

// AvailableBytesForPath walks up from targetPath until an existing directory is found
// and returns its available bytes using statfs.
func AvailableBytesForPath(targetPath string) (uint64, bool) {
	cur := filepath.Clean(targetPath)
	for {
		if _, err := os.Stat(cur); err == nil {
			_, avail, statErr := statfsCapacity(cur)
			if statErr == nil {
				return avail, true
			}
			return 0, false
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return 0, false
		}
		cur = parent
	}
}

// FormatRAM returns a human-readable RAM string or "unavailable".
func (s *SystemInfo) FormatRAM() string {
	if !s.TotalRAMKnown {
		return "unavailable"
	}
	const giB = 1024 * 1024 * 1024
	const miB = 1024 * 1024
	if s.TotalRAMBytes >= giB {
		return fmt.Sprintf("%.2f GiB", float64(s.TotalRAMBytes)/float64(giB))
	}
	return fmt.Sprintf("%.0f MiB", float64(s.TotalRAMBytes)/float64(miB))
}

// FormatCPUCores returns the core count or "unavailable".
func (s *SystemInfo) FormatCPUCores() string {
	if !s.CPUCoresKnown {
		return "unavailable"
	}
	return strconv.Itoa(s.CPUCores)
}

func detectOS(cfg probeConfig) string {
	if data, err := os.ReadFile(cfg.osTypePath); err == nil {
		if trimmed := strings.TrimSpace(string(data)); trimmed != "" {
			return strings.ToLower(trimmed)
		}
	}
	if out, err := cfg.runCmdFunc("uname", "-s"); err == nil && out != "" {
		return strings.ToLower(out)
	}
	return runtime.GOOS
}

func detectDistro(cfg probeConfig, info *SystemInfo) {
	for _, path := range cfg.osReleasePaths {
		data, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		fields := parseOSRelease(string(data))
		if v := fields["ID"]; v != "" {
			info.DistroID = strings.ToLower(v)
		}
		if v := fields["NAME"]; v != "" {
			info.DistroName = v
		}
		if v := fields["VERSION_ID"]; v != "" {
			info.DistroVersion = v
		} else if v := fields["BUILD_ID"]; v != "" {
			info.DistroVersion = v
		}
		if v := fields["PRETTY_NAME"]; v != "" {
			info.DistroPretty = v
		} else if info.DistroName != "unknown" {
			if info.DistroVersion != "unknown" {
				info.DistroPretty = info.DistroName + " " + info.DistroVersion
			} else {
				info.DistroPretty = info.DistroName
			}
		}
		return
	}
	info.DetectionWarnings = append(info.DetectionWarnings, "os-release file not readable; distribution details unavailable")
}

func parseOSRelease(content string) map[string]string {
	result := make(map[string]string)
	scanner := bufio.NewScanner(strings.NewReader(content))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		k = strings.TrimSpace(k)
		v = strings.TrimSpace(v)
		v = strings.Trim(v, `"'`)
		result[k] = v
	}
	return result
}

func detectArchitecture(cfg probeConfig, info *SystemInfo) {
	if out, err := cfg.runCmdFunc("uname", "-m"); err == nil && out != "" {
		info.RawArch = out
		if normalized := normalizeArch(out); normalized != "unknown" {
			info.Arch = normalized
			return
		}
	}
	info.Arch = normalizeArch(runtime.GOARCH)
}

func normalizeArch(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "x86_64", "amd64":
		return "amd64"
	case "aarch64", "arm64":
		return "arm64"
	case "armv7l", "armv7":
		return "armv7"
	case "armv6l", "armv6":
		return "armv6"
	case "arm":
		return "armv7"
	case "i386", "i686", "386":
		return "386"
	default:
		return "unknown"
	}
}

func detectKernel(cfg probeConfig, info *SystemInfo) {
	if data, err := os.ReadFile(cfg.osReleaseProc); err == nil {
		if trimmed := strings.TrimSpace(string(data)); trimmed != "" {
			info.KernelVersion = trimmed
			return
		}
	}
	if out, err := cfg.runCmdFunc("uname", "-r"); err == nil && out != "" {
		info.KernelVersion = out
		return
	}
	info.DetectionWarnings = append(info.DetectionWarnings, "kernel version unavailable from /proc/sys/kernel/osrelease and uname")
}

func detectCPUCores(cfg probeConfig, info *SystemInfo) {
	data, err := os.ReadFile(cfg.cpuInfoPath)
	if err != nil {
		info.DetectionWarnings = append(info.DetectionWarnings, fmt.Sprintf("unable to read %s: %v", cfg.cpuInfoPath, err))
		return
	}

	count := 0
	scanner := bufio.NewScanner(strings.NewReader(string(data)))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if strings.HasPrefix(line, "processor") {
			parts := strings.SplitN(line, ":", 2)
			if len(parts) == 2 && strings.TrimSpace(parts[0]) == "processor" {
				count++
			}
		}
	}
	if count > 0 {
		info.CPUCores = count
		info.CPUCoresKnown = true
		return
	}
	info.DetectionWarnings = append(info.DetectionWarnings, fmt.Sprintf("no processor entries found in %s", cfg.cpuInfoPath))
}

func detectTotalRAM(cfg probeConfig, info *SystemInfo) {
	data, err := os.ReadFile(cfg.memInfoPath)
	if err != nil {
		info.DetectionWarnings = append(info.DetectionWarnings, fmt.Sprintf("unable to read %s: %v", cfg.memInfoPath, err))
		return
	}

	scanner := bufio.NewScanner(strings.NewReader(string(data)))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if !strings.HasPrefix(line, "MemTotal:") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			break
		}
		kb, parseErr := strconv.ParseUint(fields[1], 10, 64)
		if parseErr != nil || kb == 0 {
			break
		}
		info.TotalRAMBytes = kb * 1024
		info.TotalRAMKnown = true
		return
	}
	info.DetectionWarnings = append(info.DetectionWarnings, fmt.Sprintf("MemTotal entry unavailable or invalid in %s", cfg.memInfoPath))
}

func detectInitSystem(cfg probeConfig) string {
	if _, err := cfg.statFunc(cfg.systemdDir); err == nil {
		return "systemd"
	}

	if data, err := os.ReadFile(cfg.pid1CommPath); err == nil {
		comm := strings.ToLower(strings.TrimSpace(string(data)))
		switch {
		case strings.Contains(comm, "systemd"):
			return "systemd"
		case strings.Contains(comm, "openrc"):
			return "openrc"
		case strings.Contains(comm, "runit"):
			return "runit"
		case strings.Contains(comm, "s6"):
			return "s6"
		case comm == "init":
			for _, p := range cfg.openrcDirs {
				if _, err := cfg.statFunc(p); err == nil {
					return "openrc"
				}
			}
			return "sysvinit"
		case comm != "":
			return comm
		}
	}

	for _, p := range cfg.openrcDirs {
		if _, err := cfg.statFunc(p); err == nil {
			return "openrc"
		}
	}

	return "unknown"
}

func detectCgroupsVersion(cfg probeConfig) string {
	controllersPath := filepath.Join(cfg.cgroupRoot, "cgroup.controllers")
	hasV2Controller := false
	if _, err := cfg.statFunc(controllersPath); err == nil {
		hasV2Controller = true
	}

	hasV1Mount := false
	hasV2Mount := hasV2Controller

	if data, err := os.ReadFile(cfg.mountsPath); err == nil {
		scanner := bufio.NewScanner(strings.NewReader(string(data)))
		for scanner.Scan() {
			fields := strings.Fields(scanner.Text())
			if len(fields) < 3 {
				continue
			}
			switch fields[2] {
			case "cgroup2":
				hasV2Mount = true
			case "cgroup":
				hasV1Mount = true
			}
		}
	}

	switch {
	case hasV2Controller && !hasV1Mount:
		return "v2"
	case hasV2Mount && hasV1Mount:
		return "hybrid (v1 + v2)"
	case hasV2Mount:
		return "v2"
	case hasV1Mount:
		return "v1"
	default:
		if _, err := cfg.statFunc(cfg.cgroupRoot); err == nil {
			return "v1"
		}
		return "unavailable"
	}
}

func detectContainerRuntimes(cfg probeConfig, info *SystemInfo) ContainerRuntimeInfo {
	var rt ContainerRuntimeInfo

	if _, err := cfg.statFunc(cfg.dockerSocketPath); err == nil {
		rt.DockerSocketPath = cfg.dockerSocketPath
	}
	if st, err := cfg.statFunc(cfg.dockerStorageDir); err == nil && st.IsDir() {
		rt.DockerStorageDir = cfg.dockerStorageDir
	}
	for _, sock := range cfg.podmanSocketDirs {
		if _, err := cfg.statFunc(sock); err == nil {
			rt.PodmanSocketPath = sock
			break
		}
	}
	if st, err := cfg.statFunc(cfg.podmanStorageDir); err == nil && st.IsDir() {
		rt.PodmanStorageDir = cfg.podmanStorageDir
	}

	if _, err := cfg.lookPathFunc("docker"); err == nil {
		rt.DockerInstalled = true
		if out, err := cfg.runCmdFunc("docker", "--version"); err == nil {
			rt.DockerVersion = out
		}
		if _, err := cfg.runCmdFunc("docker", "info", "--format", "{{.ServerVersion}}"); err == nil {
			rt.DockerDaemonRunning = true
		} else {
			info.DetectionWarnings = append(info.DetectionWarnings, "docker binary found, but daemon is not reachable or requires elevated permissions")
		}
	}

	if _, err := cfg.lookPathFunc("podman"); err == nil {
		rt.PodmanInstalled = true
		if out, err := cfg.runCmdFunc("podman", "--version"); err == nil {
			rt.PodmanVersion = out
		}
		if _, err := cfg.runCmdFunc("podman", "info", "--format", "{{.Host.Hostname}}"); err == nil {
			rt.PodmanDaemonRunning = true
		} else {
			info.DetectionWarnings = append(info.DetectionWarnings, "podman binary found, but runtime info check failed")
		}
	}

	switch {
	case rt.DockerDaemonRunning:
		rt.PreferredRuntime = "docker"
	case rt.PodmanDaemonRunning:
		rt.PreferredRuntime = "podman"
	}

	var parts []string
	if rt.DockerInstalled {
		status := "installed, daemon unreachable"
		if rt.DockerDaemonRunning {
			status = "running"
		}
		parts = append(parts, fmt.Sprintf("Docker (%s)", status))
	}
	if rt.PodmanInstalled {
		status := "installed, unreachable"
		if rt.PodmanDaemonRunning {
			status = "running"
		}
		parts = append(parts, fmt.Sprintf("Podman (%s)", status))
	}

	if len(parts) == 0 {
		rt.Summary = "None"
	} else {
		rt.Summary = strings.Join(parts, ", ")
	}
	return rt
}

func detectHostPaths(cfg probeConfig) HostPathAvailability {
	var hp HostPathAvailability
	if st, err := cfg.statFunc(cfg.sysPath); err == nil && st.IsDir() {
		hp.SysReadable = true
	}
	if st, err := cfg.statFunc(cfg.varRunPath); err == nil && st.IsDir() {
		hp.VarRunReadable = true
	}
	if st, err := cfg.statFunc(cfg.devDiskPath); err == nil && st.IsDir() {
		hp.DevDiskPresent = true
	}
	if _, err := cfg.statFunc(cfg.devKmsgPath); err == nil {
		hp.DevKmsgPresent = true
	}
	return hp
}

func detectProcFS(cfg probeConfig) ProcFSInfo {
	p := ProcFSInfo{
		UnprivilegedLimited: true,
	}

	if data, err := os.ReadFile(cfg.mountsPath); err == nil {
		scanner := bufio.NewScanner(strings.NewReader(string(data)))
		for scanner.Scan() {
			fields := strings.Fields(scanner.Text())
			if len(fields) < 4 {
				continue
			}
			if fields[1] == "/proc" && fields[2] == "proc" {
				p.Mounted = true
				for _, opt := range strings.Split(fields[3], ",") {
					if strings.HasPrefix(opt, "hidepid=") {
						p.HidePID = strings.TrimPrefix(opt, "hidepid=")
					}
				}
				break
			}
		}
	}

	if p.HidePID != "" && p.HidePID != "0" && p.HidePID != "off" {
		p.Notes = fmt.Sprintf("/proc mounted with hidepid=%s: unprivileged process-exporter will only see processes owned by its own service account", p.HidePID)
		return p
	}

	if cfg.pid1IOPath != "" {
		if _, err := os.ReadFile(cfg.pid1IOPath); err != nil {
			p.Notes = "unprivileged process-exporter cannot read /proc/<pid>/io or fd details for root/other-user processes; CPU, memory, and thread metrics from /proc/<pid>/stat remain available"
			return p
		}
	}

	p.Notes = "unprivileged process-exporter can enumerate processes; kernel restricts /proc/<pid>/io and fd metrics for processes owned by other users"
	return p
}

func detectFilesystems(cfg probeConfig, info *SystemInfo) {
	data, err := os.ReadFile(cfg.mountsPath)
	if err != nil {
		info.DetectionWarnings = append(info.DetectionWarnings, fmt.Sprintf("unable to read %s: %v", cfg.mountsPath, err))
		return
	}

	info.FilesystemsKnown = true
	seenMounts := make(map[string]bool)
	scanner := bufio.NewScanner(strings.NewReader(string(data)))
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) < 3 {
			continue
		}
		device, mountPoint, fsType := fields[0], unescapeMountField(fields[1]), fields[2]
		if !isRelevantMount(device, mountPoint, fsType) || seenMounts[mountPoint] {
			continue
		}
		seenMounts[mountPoint] = true

		fs := FilesystemInfo{
			Device:     device,
			MountPoint: mountPoint,
			FSType:     fsType,
		}
		if total, avail, err := cfg.statfsFunc(mountPoint); err == nil && total > 0 {
			fs.TotalBytes = total
			fs.AvailableBytes = avail
			fs.SizeKnown = true
		}
		info.Filesystems = append(info.Filesystems, fs)
	}
}

func isRelevantMount(device, mountPoint, fsType string) bool {
	if strings.HasPrefix(mountPoint, "/dev/shm") || strings.Contains(mountPoint, "/docker/overlay2") || strings.Contains(mountPoint, "/containers/storage") {
		return false
	}
	if stat, err := os.Stat(mountPoint); err == nil && !stat.IsDir() {
		return false
	}
	if mountPoint == "/" || mountPoint == "/opt" || mountPoint == "/var" || mountPoint == "/etc" || mountPoint == "/home" {
		return true
	}
	switch fsType {
	case "ext4", "ext3", "ext2", "xfs", "btrfs", "zfs", "f2fs", "vfat", "ntfs", "nfs", "nfs4", "cifs":
		return strings.HasPrefix(device, "/dev/") || strings.Contains(device, ":")
	default:
		return false
	}
}

func unescapeMountField(s string) string {
	replacer := strings.NewReplacer(
		`\040`, " ",
		`\011`, "\t",
		`\012`, "\n",
		`\134`, `\`,
	)
	return replacer.Replace(s)
}

func statfsCapacity(path string) (uint64, uint64, error) {
	var stat syscall.Statfs_t
	if err := syscall.Statfs(path, &stat); err != nil {
		return 0, 0, err
	}
	bsize := uint64(stat.Bsize)
	return stat.Blocks * bsize, stat.Bavail * bsize, nil
}

func runShortCommand(name string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	out, err := cmd.Output()
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(out)), nil
}
