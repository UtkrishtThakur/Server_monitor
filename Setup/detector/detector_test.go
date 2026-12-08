package detector

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestDetectWithFixtures(t *testing.T) {
	dir := t.TempDir()

	osRelease := filepath.Join(dir, "os-release")
	if err := os.WriteFile(osRelease, []byte("ID=arch\nNAME=\"Arch Linux\"\nPRETTY_NAME=\"Arch Linux\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	osType := filepath.Join(dir, "ostype")
	if err := os.WriteFile(osType, []byte("Linux\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	osReleaseProc := filepath.Join(dir, "osrelease")
	if err := os.WriteFile(osReleaseProc, []byte("6.12.1-arch1-1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	cpuInfo := filepath.Join(dir, "cpuinfo")
	if err := os.WriteFile(cpuInfo, []byte("processor\t: 0\nprocessor\t: 1\nprocessor\t: 2\nprocessor\t: 3\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	memInfo := filepath.Join(dir, "meminfo")
	if err := os.WriteFile(memInfo, []byte("MemTotal:       16384000 kB\nMemFree:         8000000 kB\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	pid1Comm := filepath.Join(dir, "comm")
	if err := os.WriteFile(pid1Comm, []byte("systemd\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	systemdDir := filepath.Join(dir, "systemd")
	if err := os.MkdirAll(systemdDir, 0o755); err != nil {
		t.Fatal(err)
	}
	cgroupRoot := filepath.Join(dir, "cgroup")
	if err := os.MkdirAll(cgroupRoot, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cgroupRoot, "cgroup.controllers"), []byte("cpu memory io\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	mounts := filepath.Join(dir, "mounts")
	if err := os.WriteFile(mounts, []byte("/dev/nvme0n1p2 / ext4 rw,relatime 0 0\ncgroup2 /sys/fs/cgroup cgroup2 rw 0 0\nproc /proc proc rw 0 0\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	cfg := probeConfig{
		osReleasePaths: []string{osRelease},
		osTypePath:     osType,
		osReleaseProc:  osReleaseProc,
		cpuInfoPath:    cpuInfo,
		memInfoPath:    memInfo,
		pid1CommPath:   pid1Comm,
		systemdDir:     systemdDir,
		cgroupRoot:     cgroupRoot,
		mountsPath:     mounts,
		statfsFunc: func(path string) (uint64, uint64, error) {
			return 100 * 1024 * 1024 * 1024, 50 * 1024 * 1024 * 1024, nil
		},
		lookPathFunc: func(name string) (string, error) {
			if name == "docker" {
				return "/usr/bin/docker", nil
			}
			return "", errors.New("not found")
		},
		runCmdFunc: func(name string, args ...string) (string, error) {
			if name == "uname" && len(args) == 1 && args[0] == "-m" {
				return "x86_64", nil
			}
			if name == "docker" && len(args) > 0 && args[0] == "--version" {
				return "Docker version 27.0.0", nil
			}
			if name == "docker" && len(args) > 0 && args[0] == "info" {
				return "27.0.0", nil
			}
			return "", errors.New("cmd failed")
		},
		statFunc: os.Stat,
	}

	info, err := detectWithConfig(cfg)
	if err != nil {
		t.Fatalf("detectWithConfig failed: %v", err)
	}

	if info.OS != "linux" {
		t.Errorf("OS = %q, want linux", info.OS)
	}
	if info.DistroID != "arch" || info.DistroPretty != "Arch Linux" {
		t.Errorf("Distro = %q (%q), want arch / Arch Linux", info.DistroID, info.DistroPretty)
	}
	if info.Arch != "amd64" || info.RawArch != "x86_64" {
		t.Errorf("Arch = %q (%q), want amd64 (x86_64)", info.Arch, info.RawArch)
	}
	if info.KernelVersion != "6.12.1-arch1-1" {
		t.Errorf("KernelVersion = %q", info.KernelVersion)
	}
	if !info.CPUCoresKnown || info.CPUCores != 4 {
		t.Errorf("CPUCores = %d (known=%v), want 4 (true)", info.CPUCores, info.CPUCoresKnown)
	}
	if !info.TotalRAMKnown || info.TotalRAMBytes != 16384000*1024 {
		t.Errorf("TotalRAMBytes = %d (known=%v)", info.TotalRAMBytes, info.TotalRAMKnown)
	}
	if info.InitSystem != "systemd" {
		t.Errorf("InitSystem = %q, want systemd", info.InitSystem)
	}
	if info.CgroupsVersion != "v2" {
		t.Errorf("CgroupsVersion = %q, want v2", info.CgroupsVersion)
	}
	if !info.Containers.DockerInstalled || !info.Containers.DockerDaemonRunning || info.Containers.PodmanInstalled {
		t.Errorf("unexpected container info: %+v", info.Containers)
	}
	if !info.FilesystemsKnown || len(info.Filesystems) != 1 || info.Filesystems[0].MountPoint != "/" {
		t.Errorf("unexpected filesystems: %+v", info.Filesystems)
	}
}

func TestDetectMissingFilesNeverZeroSilently(t *testing.T) {
	dir := t.TempDir()
	cfg := probeConfig{
		osReleasePaths: []string{filepath.Join(dir, "missing-os-release")},
		osTypePath:     filepath.Join(dir, "missing-ostype"),
		osReleaseProc:  filepath.Join(dir, "missing-osrelease"),
		cpuInfoPath:    filepath.Join(dir, "missing-cpuinfo"),
		memInfoPath:    filepath.Join(dir, "missing-meminfo"),
		pid1CommPath:   filepath.Join(dir, "missing-comm"),
		systemdDir:     filepath.Join(dir, "missing-systemd"),
		cgroupRoot:     filepath.Join(dir, "missing-cgroup"),
		mountsPath:     filepath.Join(dir, "missing-mounts"),
		statfsFunc:     func(string) (uint64, uint64, error) { return 0, 0, errors.New("statfs error") },
		lookPathFunc:   func(string) (string, error) { return "", errors.New("not found") },
		runCmdFunc:     func(string, ...string) (string, error) { return "", errors.New("unavailable") },
		statFunc:       os.Stat,
	}

	info, err := detectWithConfig(cfg)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if info.CPUCoresKnown || info.FormatCPUCores() != "unavailable" {
		t.Errorf("expected CPUCoresKnown=false and 'unavailable', got known=%v (%s)", info.CPUCoresKnown, info.FormatCPUCores())
	}
	if info.TotalRAMKnown || info.FormatRAM() != "unavailable" {
		t.Errorf("expected TotalRAMKnown=false and 'unavailable', got known=%v (%s)", info.TotalRAMKnown, info.FormatRAM())
	}
	if info.FilesystemsKnown {
		t.Errorf("expected FilesystemsKnown=false when /proc/mounts unreadable")
	}
	if info.Containers.Summary != "None" {
		t.Errorf("expected container summary None, got %q", info.Containers.Summary)
	}
	if len(info.DetectionWarnings) == 0 {
		t.Errorf("expected detection warnings when files are missing")
	}
}

func TestDetectPodmanAndProcHidePID(t *testing.T) {
	dir := t.TempDir()
	mounts := filepath.Join(dir, "mounts")
	if err := os.WriteFile(mounts, []byte("proc /proc proc rw,nosuid,nodev,noexec,relatime,hidepid=2 0 0\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	sysDir := filepath.Join(dir, "sys")
	varRunDir := filepath.Join(dir, "var-run")
	podmanSock := filepath.Join(dir, "podman.sock")
	podmanStore := filepath.Join(dir, "containers")
	_ = os.MkdirAll(sysDir, 0o755)
	_ = os.MkdirAll(varRunDir, 0o755)
	_ = os.MkdirAll(podmanStore, 0o755)
	_ = os.WriteFile(podmanSock, []byte{}, 0o600)

	cfg := probeConfig{
		osReleasePaths:   []string{filepath.Join(dir, "missing-os")},
		osTypePath:       filepath.Join(dir, "missing-ostype"),
		osReleaseProc:    filepath.Join(dir, "missing-osrelease"),
		cpuInfoPath:      filepath.Join(dir, "missing-cpuinfo"),
		memInfoPath:      filepath.Join(dir, "missing-meminfo"),
		pid1CommPath:     filepath.Join(dir, "missing-comm"),
		pid1IOPath:       filepath.Join(dir, "missing-io"),
		systemdDir:       filepath.Join(dir, "missing-systemd"),
		cgroupRoot:       filepath.Join(dir, "missing-cgroup"),
		mountsPath:       mounts,
		dockerSocketPath: filepath.Join(dir, "missing-docker.sock"),
		dockerStorageDir: filepath.Join(dir, "missing-docker-dir"),
		podmanSocketDirs: []string{podmanSock},
		podmanStorageDir: podmanStore,
		sysPath:          sysDir,
		varRunPath:       varRunDir,
		devDiskPath:      filepath.Join(dir, "missing-disk"),
		devKmsgPath:      filepath.Join(dir, "missing-kmsg"),
		hostnameFunc:     func() (string, error) { return "test-node", nil },
		statfsFunc:       func(string) (uint64, uint64, error) { return 0, 0, errors.New("n/a") },
		lookPathFunc: func(name string) (string, error) {
			if name == "podman" {
				return "/usr/bin/podman", nil
			}
			return "", errors.New("not found")
		},
		runCmdFunc: func(name string, args ...string) (string, error) {
			if name == "podman" && len(args) > 0 && args[0] == "--version" {
				return "podman version 5.2.0", nil
			}
			if name == "podman" && len(args) > 0 && args[0] == "info" {
				return "test-node", nil
			}
			return "", errors.New("fail")
		},
		statFunc: os.Stat,
	}

	info, err := detectWithConfig(cfg)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if info.Hostname != "test-node" {
		t.Errorf("Hostname = %q, want test-node", info.Hostname)
	}
	if !info.Containers.PodmanInstalled || !info.Containers.PodmanDaemonRunning || info.Containers.PreferredRuntime != "podman" {
		t.Errorf("unexpected podman detection: %+v", info.Containers)
	}
	if info.Containers.PodmanSocketPath != podmanSock || info.Containers.PodmanStorageDir != podmanStore {
		t.Errorf("unexpected podman paths: %+v", info.Containers)
	}
	if !info.HostPaths.SysReadable || !info.HostPaths.VarRunReadable || info.HostPaths.DevDiskPresent {
		t.Errorf("unexpected HostPaths: %+v", info.HostPaths)
	}
	if !info.ProcFS.Mounted || info.ProcFS.HidePID != "2" || !info.ProcFS.UnprivilegedLimited {
		t.Errorf("unexpected ProcFS info: %+v", info.ProcFS)
	}
}
