package detector

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"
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

type fakeFileInfo struct {
	os.FileInfo
	mode os.FileMode
	uid  uint32
	gid  uint32
}

func (f fakeFileInfo) Mode() os.FileMode { return f.mode }
func (f fakeFileInfo) Sys() any {
	return &syscall.Stat_t{Uid: f.uid, Gid: f.gid}
}

func TestDetectDockerSocketScenarios(t *testing.T) {
	cases := []struct {
		name           string
		contextOut     string
		secOpts        string
		daemonRunning  bool
		statInfo       os.FileInfo
		statErr        error
		wantAccessible bool
		wantVerified   bool
		wantMethod     string
		wantPlannedID  string
		wantRootless   bool
		wantUserns     bool
	}{
		{
			name:           "default rootful 0660 gid 999",
			contextOut:     "default|unix:///var/run/docker.sock",
			daemonRunning:  true,
			statInfo:       fakeFileInfo{mode: os.ModeSocket | 0o660, uid: 0, gid: 999},
			wantAccessible: true,
			wantVerified:   true,
			wantMethod:     "group-gid",
			wantPlannedID:  "65532:65532 --group-add 999",
		},
		{
			name:           "custom socket path different gid 1001",
			contextOut:     "custom|unix:///run/custom/docker.sock",
			daemonRunning:  true,
			statInfo:       fakeFileInfo{mode: os.ModeSocket | 0o660, uid: 0, gid: 1001},
			wantAccessible: true,
			wantVerified:   true,
			wantMethod:     "group-gid",
			wantPlannedID:  "65532:65532 --group-add 1001",
		},
		{
			name:           "owner-only rootful 0600 blocked",
			contextOut:     "default|unix:///var/run/docker.sock",
			daemonRunning:  true,
			statInfo:       fakeFileInfo{mode: os.ModeSocket | 0o600, uid: 0, gid: 0},
			wantAccessible: false,
			wantVerified:   false,
			wantMethod:     "unavailable",
		},
		{
			name:           "rootless docker socket 0600 uid 1000",
			contextOut:     "rootless|unix:///run/user/1000/docker.sock",
			secOpts:        "[name=rootless]",
			daemonRunning:  true,
			statInfo:       fakeFileInfo{mode: os.ModeSocket | 0o600, uid: 1000, gid: 1000},
			wantAccessible: true,
			wantVerified:   true,
			wantMethod:     "owner-uid",
			wantPlannedID:  "1000:1000",
			wantRootless:   true,
		},
		{
			name:           "missing socket",
			contextOut:     "default|unix:///var/run/missing.sock",
			daemonRunning:  false,
			statErr:        os.ErrNotExist,
			wantAccessible: false,
			wantVerified:   false,
			wantMethod:     "unavailable",
		},
		{
			name:           "invalid socket regular file",
			contextOut:     "default|unix:///var/run/not-a-socket",
			daemonRunning:  false,
			statInfo:       fakeFileInfo{mode: 0o660, uid: 0, gid: 0},
			wantAccessible: false,
			wantVerified:   false,
			wantMethod:     "unavailable",
		},
		{
			name:           "inaccessible socket 0000",
			contextOut:     "default|unix:///var/run/docker.sock",
			daemonRunning:  false,
			statInfo:       fakeFileInfo{mode: os.ModeSocket | 0o000, uid: 0, gid: 0},
			wantAccessible: false,
			wantVerified:   false,
			wantMethod:     "unavailable",
		},
		{
			name:           "non-unix tcp endpoint",
			contextOut:     "remote|tcp://10.0.0.5:2375",
			daemonRunning:  true,
			wantAccessible: false,
			wantVerified:   false,
			wantMethod:     "unavailable",
		},
		{
			name:           "userns-remap blocks group-gid",
			contextOut:     "default|unix:///var/run/docker.sock",
			secOpts:        "[name=userns]",
			daemonRunning:  true,
			statInfo:       fakeFileInfo{mode: os.ModeSocket | 0o660, uid: 0, gid: 999},
			wantAccessible: false,
			wantVerified:   false,
			wantMethod:     "unavailable",
			wantUserns:     true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := probeConfig{
				runCmdFunc: func(name string, args ...string) (string, error) {
					if name == "docker" && len(args) > 0 && args[0] == "context" {
						return tc.contextOut, nil
					}
					if name == "docker" && len(args) > 0 && args[0] == "info" {
						return tc.secOpts, nil
					}
					return "", errors.New("not mocked")
				},
				statFunc: func(string) (os.FileInfo, error) {
					if tc.statErr != nil {
						return nil, tc.statErr
					}
					return tc.statInfo, nil
				},
			}
			ds := detectDockerSocket(cfg, tc.daemonRunning)
			if ds.Accessible != tc.wantAccessible {
				t.Errorf("Accessible = %v, want %v (reason=%q)", ds.Accessible, tc.wantAccessible, ds.Reason)
			}
			if ds.Verified != tc.wantVerified {
				t.Errorf("Verified = %v, want %v", ds.Verified, tc.wantVerified)
			}
			if ds.AccessMethod != tc.wantMethod {
				t.Errorf("AccessMethod = %q, want %q", ds.AccessMethod, tc.wantMethod)
			}
			if tc.wantPlannedID != "" && ds.PlannedContainerID != tc.wantPlannedID {
				t.Errorf("PlannedContainerID = %q, want %q", ds.PlannedContainerID, tc.wantPlannedID)
			}
			if ds.Rootless != tc.wantRootless {
				t.Errorf("Rootless = %v, want %v", ds.Rootless, tc.wantRootless)
			}
			if ds.UsernsRemap != tc.wantUserns {
				t.Errorf("UsernsRemap = %v, want %v", ds.UsernsRemap, tc.wantUserns)
			}
		})
	}
}

func TestDetectSecurityPolicies(t *testing.T) {
	tmp := t.TempDir()

	write := func(name, content string) string {
		p := filepath.Join(tmp, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", p, err)
		}
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatalf("write %s: %v", p, err)
		}
		return p
	}
	mkdir := func(name string) string {
		p := filepath.Join(tmp, name)
		if err := os.MkdirAll(p, 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", p, err)
		}
		return p
	}

	cases := []struct {
		name               string
		setup              func() (probeConfig, *SystemInfo)
		wantSELinuxEnabled bool
		wantSELinuxMode    string
		wantAAEnabled      bool
		wantAAProfiles     int
		wantAAKnown        bool
		wantDockerSE       bool
		wantDockerAA       bool
		wantWarningsMin    int
	}{
		{
			name: "selinux_disabled",
			setup: func() (probeConfig, *SystemInfo) {
				cfg := probeConfig{
					selinuxDir:     filepath.Join(tmp, "none-se"),
					selinuxEnforce: filepath.Join(tmp, "none-se-enf"),
					lookPathFunc:   func(string) (string, error) { return "", errors.New("missing") },
					statFunc:       os.Stat,
				}
				return cfg, &SystemInfo{}
			},
			wantSELinuxEnabled: false,
			wantSELinuxMode:    "disabled",
		},
		{
			name: "selinux_permissive",
			setup: func() (probeConfig, *SystemInfo) {
				dir := mkdir("se-perm")
				enf := write("se-perm/enforce", "0\n")
				cfg := probeConfig{
					selinuxDir:     dir,
					selinuxEnforce: enf,
					statFunc:       os.Stat,
				}
				return cfg, &SystemInfo{}
			},
			wantSELinuxEnabled: true,
			wantSELinuxMode:    "permissive",
		},
		{
			name: "selinux_enforcing_with_docker",
			setup: func() (probeConfig, *SystemInfo) {
				dir := mkdir("se-enf")
				enf := write("se-enf/enforce", "1\n")
				cfg := probeConfig{
					selinuxDir:     dir,
					selinuxEnforce: enf,
					statFunc:       os.Stat,
					lookPathFunc:   func(name string) (string, error) { return "/usr/bin/" + name, nil },
					runCmdFunc: func(name string, args ...string) (string, error) {
						if name == "docker" {
							return `["name=selinux","name=seccomp,profile=builtin"]`, nil
						}
						return "", errors.New("unexpected")
					},
				}
				return cfg, &SystemInfo{Containers: ContainerRuntimeInfo{DockerDaemonRunning: true}}
			},
			wantSELinuxEnabled: true,
			wantSELinuxMode:    "enforcing",
			wantDockerSE:       true,
			wantWarningsMin:    1,
		},
		{
			name: "apparmor_disabled",
			setup: func() (probeConfig, *SystemInfo) {
				en := write("aa-dis/enabled", "N\n")
				cfg := probeConfig{
					apparmorDir:     filepath.Join(tmp, "aa-dis-missing"),
					apparmorEnabled: en,
					statFunc:        os.Stat,
				}
				return cfg, &SystemInfo{}
			},
			wantSELinuxMode: "disabled",
			wantAAEnabled:   false,
		},
		{
			name: "apparmor_enabled_with_profiles",
			setup: func() (probeConfig, *SystemInfo) {
				dir := mkdir("aa-on")
				prof := write("aa-on/profiles", "docker-default (enforce)\n/usr/sbin/rsyslogd (enforce)\n")
				cfg := probeConfig{
					apparmorDir:      dir,
					apparmorProfiles: prof,
					statFunc:         os.Stat,
					lookPathFunc:     func(name string) (string, error) { return "/usr/bin/" + name, nil },
					runCmdFunc: func(name string, args ...string) (string, error) {
						if name == "docker" {
							return `["name=apparmor","name=seccomp,profile=builtin"]`, nil
						}
						return "", errors.New("unexpected")
					},
				}
				return cfg, &SystemInfo{Containers: ContainerRuntimeInfo{DockerDaemonRunning: true}}
			},
			wantSELinuxMode: "disabled",
			wantAAEnabled:   true,
			wantAAProfiles:  2,
			wantAAKnown:     true,
			wantDockerAA:    true,
		},
		{
			name: "missing_security_interfaces",
			setup: func() (probeConfig, *SystemInfo) {
				return probeConfig{
					selinuxDir:       filepath.Join(tmp, "missing-1"),
					selinuxEnforce:   filepath.Join(tmp, "missing-2"),
					apparmorDir:      filepath.Join(tmp, "missing-3"),
					apparmorEnabled:  filepath.Join(tmp, "missing-4"),
					apparmorProfiles: filepath.Join(tmp, "missing-5"),
					statFunc:         os.Stat,
				}, &SystemInfo{}
			},
			wantSELinuxMode: "disabled",
			wantAAEnabled:   false,
		},
		{
			name: "unavailable_commands_fallback",
			setup: func() (probeConfig, *SystemInfo) {
				return probeConfig{
					statFunc:     os.Stat,
					lookPathFunc: func(string) (string, error) { return "", errors.New("not found") },
				}, &SystemInfo{Containers: ContainerRuntimeInfo{DockerDaemonRunning: true}}
			},
			wantSELinuxMode: "disabled",
			wantAAEnabled:   false,
		},
		{
			name: "getenforce_and_aa_status_fallback",
			setup: func() (probeConfig, *SystemInfo) {
				dir := mkdir("aa-cmd")
				return probeConfig{
					apparmorDir: dir,
					statFunc:    os.Stat,
					lookPathFunc: func(name string) (string, error) {
						return "/usr/sbin/" + name, nil
					},
					runCmdFunc: func(name string, args ...string) (string, error) {
						switch name {
						case "getenforce":
							return "Enforcing", nil
						case "aa-status":
							return "14", nil
						default:
							return "", errors.New("no")
						}
					},
				}, &SystemInfo{}
			},
			wantSELinuxEnabled: true,
			wantSELinuxMode:    "enforcing",
			wantAAEnabled:      true,
			wantAAProfiles:     14,
			wantAAKnown:        true,
			wantWarningsMin:    2,
		},
		{
			name: "combined_selinux_and_apparmor_conflict_warning",
			setup: func() (probeConfig, *SystemInfo) {
				seDir := mkdir("both-se")
				seEnf := write("both-se/enforce", "1\n")
				aaDir := mkdir("both-aa")
				aaProf := write("both-aa/profiles", "docker-default (enforce)\n")
				return probeConfig{
					selinuxDir:       seDir,
					selinuxEnforce:   seEnf,
					apparmorDir:      aaDir,
					apparmorProfiles: aaProf,
					statFunc:         os.Stat,
				}, &SystemInfo{}
			},
			wantSELinuxEnabled: true,
			wantSELinuxMode:    "enforcing",
			wantAAEnabled:      true,
			wantAAProfiles:     1,
			wantAAKnown:        true,
			wantWarningsMin:    2,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg, info := tc.setup()
			sec := detectSecurityPolicies(cfg, info)
			if sec.SELinux.Enabled != tc.wantSELinuxEnabled {
				t.Errorf("SELinux.Enabled = %v, want %v", sec.SELinux.Enabled, tc.wantSELinuxEnabled)
			}
			if sec.SELinux.Mode != tc.wantSELinuxMode {
				t.Errorf("SELinux.Mode = %q, want %q", sec.SELinux.Mode, tc.wantSELinuxMode)
			}
			if sec.SELinux.DockerSELinux != tc.wantDockerSE {
				t.Errorf("SELinux.DockerSELinux = %v, want %v", sec.SELinux.DockerSELinux, tc.wantDockerSE)
			}
			if sec.AppArmor.Enabled != tc.wantAAEnabled {
				t.Errorf("AppArmor.Enabled = %v, want %v", sec.AppArmor.Enabled, tc.wantAAEnabled)
			}
			if sec.AppArmor.ProfilesKnown != tc.wantAAKnown {
				t.Errorf("AppArmor.ProfilesKnown = %v, want %v", sec.AppArmor.ProfilesKnown, tc.wantAAKnown)
			}
			if tc.wantAAKnown && sec.AppArmor.ProfilesLoaded != tc.wantAAProfiles {
				t.Errorf("AppArmor.ProfilesLoaded = %d, want %d", sec.AppArmor.ProfilesLoaded, tc.wantAAProfiles)
			}
			if sec.AppArmor.DockerAppArmor != tc.wantDockerAA {
				t.Errorf("AppArmor.DockerAppArmor = %v, want %v", sec.AppArmor.DockerAppArmor, tc.wantDockerAA)
			}
			if len(sec.Warnings) < tc.wantWarningsMin {
				t.Errorf("len(Warnings) = %d, want >= %d (%v)", len(sec.Warnings), tc.wantWarningsMin, sec.Warnings)
			}
		})
	}
}
