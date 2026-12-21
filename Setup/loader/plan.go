package loader

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/user"
	"path/filepath"
	"strings"

	"server-monitoring/setup/detector"
	"server-monitoring/setup/logging"
)

// ExecutionMode determines how Setup handles the generated installation plan.
type ExecutionMode int

const (
	ModeNormal ExecutionMode = iota
	ModeDetectOnly
	ModeDryRun
)

// String returns the human-readable execution mode label.
func (m ExecutionMode) String() string {
	switch m {
	case ModeNormal:
		return "NORMAL"
	case ModeDetectOnly:
		return "DETECT ONLY"
	case ModeDryRun:
		return "DRY RUN"
	default:
		return "UNKNOWN"
	}
}

// PlanRequest describes the validated monitoring capabilities to plan for.
type PlanRequest struct {
	EnableNodeExporter    bool
	EnableCadvisor        bool
	CadvisorProfile       CadvisorProfile
	EnableProcessExporter bool
	EnablePortViewer      bool
	EnablePrometheus      bool
	SupportedFeatures     []string
	UnsupportedFeatures   []string
}

// ComponentPlan captures all planned actions and artifacts for a single component.
type ComponentPlan struct {
	Name             string
	Version          string
	TargetArch       string
	InstallMethod    string
	UpstreamSource   string
	ArchiveURL       string
	ChecksumsURL     string
	ImageRef         string
	Runtime          string
	Mounts           []string
	Binaries         []string
	ConfigFiles      []string
	DataDir          string
	Retention        string
	ServiceUnitPath  string
	ServiceName      string
	ServiceAccount   string
	EnabledAtBoot    bool
	ExecCommand      string
	SecuritySettings []string
	ListenAddr       string
	HealthURL        string
	Purpose          string
}

// InstallPlan holds the complete planned installation operations separated from execution.
type InstallPlan struct {
	System              *detector.SystemInfo
	Paths               Paths
	TargetArch          string
	HostLabel           string
	SupportedFeatures   []string
	UnsupportedFeatures []string
	Directories         []DirectorySpec
	ServiceAccounts     []string
	InternalNetworks    []string
	Ports               PortPlan
	Components          []ComponentPlan
	ScrapeTargets       []ScrapeTarget
	RollbackActions     []string
	InitSystem          string
	InitSupported       bool
	Blocked             bool
	Precheck            *PrecheckReport
	Warnings            []string
}

type planExecutor struct {
	geteuid               func() int
	ensureUser            func(string, *logging.Logger) error
	ensureDirSpecs        func([]DirectorySpec, bool, *logging.Logger) error
	attachHostLog         func(*logging.Logger, string) error
	installNodeExporter   func(context.Context, *detector.SystemInfo, InstallOptions, *logging.Logger) (ComponentStatus, error)
	installDockerProxy    func(context.Context, *detector.SystemInfo, InstallOptions, *logging.Logger) (ComponentStatus, error)
	installCadvisor       func(context.Context, *detector.SystemInfo, InstallOptions, *logging.Logger) (ComponentStatus, error)
	installProcessExp     func(context.Context, *detector.SystemInfo, InstallOptions, *logging.Logger) (ComponentStatus, error)
	installPortViewer     func(context.Context, *detector.SystemInfo, InstallOptions, string, *logging.Logger) (ComponentStatus, error)
	installPrometheus     func(context.Context, *detector.SystemInfo, []ScrapeTarget, InstallOptions, *logging.Logger) (ComponentStatus, error)
	inspectJournaldStatus func([]string, *logging.Logger, io.Writer)
}

func defaultPlanExecutor() planExecutor {
	return planExecutor{
		geteuid:               os.Geteuid,
		ensureUser:            EnsureSystemUser,
		ensureDirSpecs:        EnsureDirectorySpecs,
		attachHostLog:         func(l *logging.Logger, p string) error { return l.AddLogFile(p) },
		installNodeExporter:   InstallNodeExporter,
		installDockerProxy:    InstallDockerProxy,
		installCadvisor:       InstallCadvisor,
		installProcessExp:     InstallProcessExporter,
		installPortViewer:     InstallPortViewer,
		installPrometheus:     InstallPrometheus,
		inspectJournaldStatus: InspectServiceJournalLogs,
	}
}

// BuildInstallPlan validates host/selection inputs, runs non-mutating pre-installation
// checks, and constructs a complete installation plan without modifying the host.
func BuildInstallPlan(sysInfo *detector.SystemInfo, req PlanRequest, opts InstallOptions) (*InstallPlan, error) {
	return buildInstallPlanWithPrecheckEnv(sysInfo, req, opts, defaultPrecheckEnv())
}

func buildInstallPlanWithPrecheckEnv(sysInfo *detector.SystemInfo, req PlanRequest, opts InstallOptions, pEnv precheckEnv) (*InstallPlan, error) {
	if sysInfo == nil {
		return nil, errors.New("system information is required to build an installation plan")
	}
	if sysInfo.OS != "linux" {
		return nil, fmt.Errorf("unsupported operating system %q (Linux required)", sysInfo.OS)
	}
	if !req.EnableNodeExporter && !req.EnableCadvisor && !req.EnableProcessExporter && !req.EnablePortViewer && !req.EnablePrometheus {
		return nil, errors.New("at least one supported monitoring component must be selected")
	}

	archCandidates, err := MapUpstreamArch(sysInfo.Arch)
	if err != nil {
		return nil, err
	}
	targetArch := archCandidates[0]

	hostLabel := "localhost"
	if sysInfo.Hostname != "" && sysInfo.Hostname != "unknown" {
		hostLabel = sysInfo.Hostname
	}

	paths := opts.Paths
	precheck := runPreInstallChecksWithEnv(sysInfo, req, opts, pEnv)

	portProbe := PortProbe{
		ProcNetTCPPaths: pEnv.procNetTCPPaths,
		CheckListening: func(host string, port int) bool {
			if pEnv.dialPort != nil {
				return pEnv.dialPort(port)
			}
			return isTCPPortOccupied(host, port)
		},
		IsServiceActive: pEnv.isServiceActive,
		IdentifyOwner:   identifyPortOwner,
	}
	portPlan, err := AllocatePortsWithProbe(req, opts.Ports, portProbe)
	if err != nil {
		return nil, err
	}

	// If explicit port overrides or auto-allocation are active, replace the default port check
	// entries/conflicts produced by runPreInstallChecksWithEnv with the centralized PortPlan results.
	if opts.Ports.AutoAllocate || opts.Ports.NodeExporterPort != 0 || opts.Ports.PrometheusPort != 0 || opts.Ports.CadvisorPort != 0 || opts.Ports.ProcessExporterPort != 0 || opts.Ports.PortViewerPort != 0 {
		var filteredConflicts []string
		for _, c := range precheck.Conflicts {
			if strings.HasPrefix(c, "port ") {
				continue
			}
			filteredConflicts = append(filteredConflicts, c)
		}
		precheck.Conflicts = append(filteredConflicts, portPlan.Conflicts...)
		precheck.Warnings = append(precheck.Warnings, portPlan.Warnings...)
		precheck.PortChecks = precheck.PortChecks[:0]
		for _, ap := range portPlan.Entries {
			precheck.PortChecks = append(precheck.PortChecks, PortCheckResult{
				Port:           ap.AllocatedPort,
				Address:        ap.Address,
				Component:      ap.Component,
				Occupied:       ap.Occupied,
				ManagedService: ap.ManagedService,
				Status:         ap.Reason,
			})
		}
	}

	plan := &InstallPlan{
		System:              sysInfo,
		Paths:               paths,
		TargetArch:          targetArch,
		HostLabel:           hostLabel,
		SupportedFeatures:   append([]string(nil), req.SupportedFeatures...),
		UnsupportedFeatures: append([]string(nil), req.UnsupportedFeatures...),
		Directories:         PlannedDirectories(paths, req.EnableNodeExporter, req.EnableCadvisor, req.EnableProcessExporter, req.EnablePrometheus),
		Ports:               portPlan,
		ScrapeTargets:       portPlan.BuildScrapeTargets(req),
		InitSystem:          sysInfo.InitSystem,
		InitSupported:       sysInfo.InitSystem == "systemd",
		Precheck:            precheck,
		Blocked:             precheck.HasBlockingConflicts(),
	}

	if !plan.InitSupported {
		plan.Warnings = append(plan.Warnings,
			fmt.Sprintf("detected init system %q is not systemd; normal installation requires systemd", sysInfo.InitSystem))
	}
	if len(sysInfo.Security.Warnings) > 0 {
		plan.Warnings = append(plan.Warnings, sysInfo.Security.Warnings...)
	}
	if req.EnableCadvisor && sysInfo.Security.SELinux.Enabled && sysInfo.Security.SELinux.Mode == "enforcing" {
		plan.Warnings = append(plan.Warnings,
			"cAdvisor with SELinux enforcing: installer will NOT disable SELinux, add label=disable, or switch to --privileged; verify host policy permits read-only socket/cgroup access")
	}

	addAccount := func(acct string) {
		for _, existing := range plan.ServiceAccounts {
			if existing == acct {
				return
			}
		}
		plan.ServiceAccounts = append(plan.ServiceAccounts, acct)
	}

	if req.EnableNodeExporter {
		rel := Versions.NodeExporter
		neArchiveArch := targetArch
		if neArchiveArch == "386" {
			neArchiveArch = "i386"
		}
		neEnvPath := filepath.Join(paths.ConfigDir, "node_exporter", "flags.env")
		addAccount(rel.ServiceAccount)
		neAddr := portPlan.NodeExporter.Address
		if neAddr == "" {
			neAddr = rel.ListenAddr
		}
		plan.Components = append(plan.Components, ComponentPlan{
			Name:             rel.Name,
			Version:          rel.Label,
			TargetArch:       "linux/" + targetArch,
			InstallMethod:    "native binary tarball (SHA256 verified)",
			UpstreamSource:   rel.UpstreamSource,
			ArchiveURL:       rel.ArchiveURL("node_exporter", neArchiveArch),
			ChecksumsURL:     rel.ChecksumsURL,
			Binaries:         []string{filepath.Join(paths.BinDir(), "node_exporter")},
			ConfigFiles:      []string{neEnvPath},
			ServiceUnitPath:  filepath.Join(paths.SystemdDir, rel.ServiceName+".service"),
			ServiceName:      rel.ServiceName + ".service",
			ServiceAccount:   rel.ServiceAccount,
			EnabledAtBoot:    true,
			ExecCommand:      NodeExporterExecCommand(paths),
			SecuritySettings: NodeExporterSecuritySettings(),
			ListenAddr:       neAddr,
			HealthURL:        "http://" + neAddr + "/metrics",
			Purpose:          nodeExporterPurpose(req.SupportedFeatures),
		})
	}

	if req.EnableCadvisor {
		rel := Versions.Cadvisor
		supported, runtimeName, reason := CheckCadvisorSupport(sysInfo)
		runtimeDisplay := runtimeName
		runtimeBin := "/usr/bin/" + runtimeName
		if !supported {
			runtimeDisplay = "unavailable (" + reason + ")"
			runtimeBin = "<container-runtime>"
		}

		if req.CadvisorProfile == CadvisorProfileRestricted && runtimeName == "docker" {
			plan.InternalNetworks = append(plan.InternalNetworks, CadvisorInternalNetwork)
			proxyBin := filepath.Join(paths.BinDir(), "docker-proxy")
			sock := "/var/run/docker.sock"
			if sysInfo.Containers.DockerSocketPath != "" {
				sock = sysInfo.Containers.DockerSocketPath
			}
			plan.Components = append(plan.Components, ComponentPlan{
				Name:            "Docker API Proxy",
				Version:         "pinned (" + DockerProxyImageDigest[:19] + "...)",
				TargetArch:      "linux/" + targetArch,
				InstallMethod:   "compiled Go binary + pinned distroless container on internal-only network",
				UpstreamSource:  DockerProxyImageRef,
				ImageRef:        DockerProxyImageRef,
				Runtime:         "docker",
				Mounts:          []string{sock + ":/var/run/docker.sock:ro", proxyBin + ":/usr/local/bin/docker-proxy:ro"},
				Binaries:        []string{proxyBin},
				ServiceUnitPath: filepath.Join(paths.SystemdDir, DockerProxyServiceName+".service"),
				ServiceName:     DockerProxyServiceName + ".service",
				ServiceAccount:  "root (container runtime daemon)",
				EnabledAtBoot:   true,
				ExecCommand:     fmt.Sprintf("%s run --rm --name %s --network %s --cap-drop ALL --security-opt no-new-privileges:true --read-only --cpus 0.1 --memory 64m ... %s /usr/local/bin/docker-proxy --listen=:2375 --socket=/var/run/docker.sock", runtimeBin, DockerProxyServiceName, CadvisorInternalNetwork, DockerProxyImageRef),
				SecuritySettings: []string{
					"--cap-drop=ALL, --security-opt=no-new-privileges:true, --read-only, --cpus=0.1, --memory=64m",
					"internal-only network " + CadvisorInternalNetwork + " (no host port published)",
					"GET/HEAD allowlist only (POST/PUT/PATCH/DELETE rejected 405; unapproved paths 403); Config.Env/Cmd/Entrypoint/Labels/Binds/Mounts redacted",
				},
				ListenAddr: "internal:" + DockerProxyServiceName + ":2375",
				HealthURL:  "http://127.0.0.1:2375/healthz (ExecStartPost docker exec readiness check)",
				Purpose:    "Restricted read-only Docker API proxy for cAdvisor",
			})
		}

		cadAddr := portPlan.Cadvisor.Address
		if cadAddr == "" {
			cadAddr = rel.ListenAddr
		}
		plan.Components = append(plan.Components, ComponentPlan{
			Name:             rel.Name,
			Version:          rel.Label,
			TargetArch:       "linux/" + targetArch,
			InstallMethod:    fmt.Sprintf("pinned official container image via %s (profile=%s, managed by systemd)", runtimeDisplay, req.CadvisorProfile.String()),
			UpstreamSource:   rel.UpstreamSource,
			ImageRef:         rel.ImageRef,
			Runtime:          runtimeName,
			Mounts:           CadvisorMounts(sysInfo, runtimeName, req.CadvisorProfile),
			ServiceUnitPath:  filepath.Join(paths.SystemdDir, rel.ServiceName+".service"),
			ServiceName:      rel.ServiceName + ".service",
			ServiceAccount:   rel.ServiceAccount,
			EnabledAtBoot:    true,
			ExecCommand:      CadvisorExecCommand(runtimeBin, sysInfo, runtimeName, req.CadvisorProfile),
			SecuritySettings: CadvisorSecurityNotes(req.CadvisorProfile, runtimeName),
			ListenAddr:       cadAddr,
			HealthURL:        "http://" + cadAddr + "/metrics",
			Purpose:          "Container Monitoring (CPU, memory, network, filesystem)",
		})
	}

	if req.EnableProcessExporter {
		rel := Versions.ProcessExporter
		peCfgPath := filepath.Join(paths.ConfigDir, "process_exporter", "process-exporter.yml")
		addAccount(rel.ServiceAccount)
		peAddr := portPlan.ProcessExporter.Address
		if peAddr == "" {
			peAddr = rel.ListenAddr
		}
		plan.Components = append(plan.Components, ComponentPlan{
			Name:             rel.Name,
			Version:          rel.Label,
			TargetArch:       "linux/" + targetArch,
			InstallMethod:    "native binary tarball (SHA256 verified)",
			UpstreamSource:   rel.UpstreamSource,
			ArchiveURL:       rel.ArchiveURL("process-exporter", targetArch),
			ChecksumsURL:     rel.ChecksumsURL,
			Binaries:         []string{filepath.Join(paths.BinDir(), "process-exporter")},
			ConfigFiles:      []string{peCfgPath},
			ServiceUnitPath:  filepath.Join(paths.SystemdDir, rel.ServiceName+".service"),
			ServiceName:      rel.ServiceName + ".service",
			ServiceAccount:   rel.ServiceAccount,
			EnabledAtBoot:    true,
			ExecCommand:      ProcessExporterExecCommand(paths, peCfgPath),
			SecuritySettings: ProcessExporterSecuritySettings(),
			ListenAddr:       peAddr,
			HealthURL:        "http://" + peAddr + "/metrics",
			Purpose:          "Process Monitoring (CPU, memory, threads grouped by executable)",
		})
	}

	if req.EnablePortViewer {
		rel := Versions.PortViewer
		addAccount(rel.ServiceAccount)
		pvAddr := portPlan.PortViewer.Address
		if pvAddr == "" {
			pvAddr = rel.ListenAddr
		}
		plan.Components = append(plan.Components, ComponentPlan{
			Name:             rel.Name,
			Version:          rel.Label,
			TargetArch:       "linux/" + targetArch,
			InstallMethod:    "prebuilt Go binary (from Port_Viewer/bin, no host Go required)",
			UpstreamSource:   rel.UpstreamSource,
			Binaries:         []string{filepath.Join(paths.BinDir(), "port-viewer")},
			ServiceUnitPath:  filepath.Join(paths.SystemdDir, rel.ServiceName+".service"),
			ServiceName:      rel.ServiceName + ".service",
			ServiceAccount:   rel.ServiceAccount,
			EnabledAtBoot:    true,
			ExecCommand:      PortViewerExecCommand(paths, pvAddr),
			SecuritySettings: PortViewerSecuritySettings(),
			ListenAddr:       pvAddr,
			HealthURL:        "http://" + pvAddr + "/healthz, http://" + pvAddr + "/metrics",
			Purpose:          "Active TCP listening & UDP bound port discovery with process attribution",
		})
	}

	if req.EnablePrometheus {
		rel := Versions.Prometheus
		promConfigPath := filepath.Join(paths.ConfigDir, "prometheus", "prometheus.yml")
		promDataPath := filepath.Join(paths.DataDir, "prometheus")
		addAccount(rel.ServiceAccount)
		promAddr := portPlan.Prometheus.Address
		if promAddr == "" {
			promAddr = rel.ListenAddr
		}
		plan.Components = append(plan.Components, ComponentPlan{
			Name:           rel.Name,
			Version:        rel.Label,
			TargetArch:     "linux/" + targetArch,
			InstallMethod:  "native binary tarball (SHA256 verified)",
			UpstreamSource: rel.UpstreamSource,
			ArchiveURL:     rel.ArchiveURL("prometheus", targetArch),
			ChecksumsURL:   rel.ChecksumsURL,
			Binaries: []string{
				filepath.Join(paths.BinDir(), "prometheus"),
				filepath.Join(paths.BinDir(), "promtool"),
			},
			ConfigFiles:      []string{promConfigPath},
			DataDir:          promDataPath,
			Retention:        fmt.Sprintf("%s (--storage.tsdb.retention.time=%s)", Versions.RetentionTime, Versions.RetentionTime),
			ServiceUnitPath:  filepath.Join(paths.SystemdDir, rel.ServiceName+".service"),
			ServiceName:      rel.ServiceName + ".service",
			ServiceAccount:   rel.ServiceAccount,
			EnabledAtBoot:    true,
			ExecCommand:      PrometheusExecCommand(paths, promConfigPath, promDataPath),
			SecuritySettings: PrometheusSecuritySettings(promDataPath),
			ListenAddr:       promAddr,
			HealthURL:        "http://" + promAddr + "/-/ready",
			Purpose:          "Time-series metrics collection, validation & storage",
		})
	}

	plan.RollbackActions = []string{
		"On installation failure: stop and disable only systemd units created during this run, remove newly created unit files/binaries, and remove newly created internal network (never touches pre-existing resources or TSDB data)",
	}

	return plan, nil
}

func nodeExporterPurpose(features []string) string {
	var ne []string
	for _, f := range features {
		if strings.Contains(f, "CPU") || strings.Contains(f, "Memory") || strings.Contains(f, "Disk") || strings.Contains(f, "Network") {
			ne = append(ne, f)
		}
	}
	if len(ne) == 0 {
		return "Host Monitoring"
	}
	return strings.Join(ne, ", ")
}

// ExecutePlan dispatches the installation plan according to the chosen ExecutionMode.
func ExecutePlan(ctx context.Context, plan *InstallPlan, mode ExecutionMode, opts InstallOptions, out io.Writer, logger *logging.Logger) ([]ComponentStatus, error) {
	return executePlanWithRunner(ctx, plan, mode, opts, out, logger, defaultPlanExecutor())
}

func executePlanWithRunner(ctx context.Context, plan *InstallPlan, mode ExecutionMode, opts InstallOptions, out io.Writer, logger *logging.Logger, runner planExecutor) ([]ComponentStatus, error) {
	if out == nil {
		out = os.Stdout
	}
	clog := logger.WithComponent("executor")

	switch mode {
	case ModeDetectOnly:
		clog.Info("Detect-only mode active; skipping installation execution")
		return nil, nil

	case ModeDryRun:
		if plan == nil {
			return nil, errors.New("installation plan is required for dry-run")
		}
		renderDryRunPlan(plan, out, logger)
		return nil, nil

	case ModeNormal:
		if plan == nil {
			return nil, errors.New("installation plan is required")
		}
		if plan.Blocked || (plan.Precheck != nil && plan.Precheck.HasBlockingConflicts()) {
			var conflicts []string
			if plan.Precheck != nil {
				conflicts = plan.Precheck.Conflicts
			}
			return nil, fmt.Errorf("installation plan is BLOCKED due to pre-installation conflicts:\n  - %s",
				strings.Join(conflicts, "\n  - "))
		}
		if !plan.InitSupported {
			return nil, fmt.Errorf("unsupported init system %q (systemd is required in this initial release)", plan.InitSystem)
		}
		if runner.geteuid() != 0 {
			return nil, errors.New("root privileges are required to install binaries, system users, and systemd services (re-run with sudo)")
		}

		rb := NewRollbackState()
		if promDataDir := filepath.Join(opts.Paths.DataDir, "prometheus"); dirExists(promDataDir) {
			rb.ProtectDir(promDataDir)
		}

		for _, acct := range plan.ServiceAccounts {
			_, lookupErr := user.Lookup(acct)
			existed := lookupErr == nil
			if err := runner.ensureUser(acct, logger); err != nil {
				rb.Rollback(ctx, logger)
				return nil, err
			}
			rb.RecordUser(acct, existed)
		}

		dirExisted := make(map[string]bool, len(plan.Directories))
		for _, d := range plan.Directories {
			dirExisted[d.Path] = dirExists(d.Path)
		}
		if err := runner.ensureDirSpecs(plan.Directories, true, logger); err != nil {
			for _, d := range plan.Directories {
				if !dirExisted[d.Path] && dirExists(d.Path) {
					rb.RecordDirectory(d.Path, false)
				}
			}
			rb.Rollback(ctx, logger)
			return nil, fmt.Errorf("prepare installation directories: %w", err)
		}
		for _, d := range plan.Directories {
			rb.RecordDirectory(d.Path, dirExisted[d.Path])
		}

		hostLogPath := filepath.Join(opts.Paths.LogDir, "setup.log")
		if logger != nil {
			if err := runner.attachHostLog(logger, hostLogPath); err != nil {
				clog.Warn("Could not attach secondary log file %s: %v", hostLogPath, err)
			} else {
				clog.Info("Mirroring setup logs to %s", hostLogPath)
			}
		}

		var statuses []ComponentStatus
		var serviceNames []string
		for _, comp := range plan.Components {
			unitBackup, _ := CaptureFileBackup(comp.ServiceUnitPath)
			binBackups := make([]FileBackup, 0, len(comp.Binaries))
			for _, b := range comp.Binaries {
				if bk, bkErr := CaptureFileBackup(b); bkErr == nil {
					binBackups = append(binBackups, bk)
				}
			}
			cfgBackups := make([]FileBackup, 0, len(comp.ConfigFiles))
			for _, cf := range comp.ConfigFiles {
				if bk, bkErr := CaptureFileBackup(cf); bkErr == nil {
					cfgBackups = append(cfgBackups, bk)
				}
			}

			recordPreInstallRollback := func(compName, serviceName string) {
				if unitBackup.Path != "" {
					rb.RecordUnitFile(unitBackup)
				}
				for _, bk := range binBackups {
					if bk.Path != "" {
						rb.RecordFile(bk)
					}
				}
				for _, bk := range cfgBackups {
					if bk.Path != "" {
						rb.RecordFile(bk)
					}
				}
				if serviceName != "" {
					alreadyPresent := unitBackup.Existed
					rb.RecordServiceEnabled(serviceName, alreadyPresent)
					rb.RecordServiceStarted(serviceName, alreadyPresent)
				}
				if compName == "Docker API Proxy" && !unitBackup.Existed {
					rb.RecordDockerContainer(DockerProxyServiceName, false)
					rb.RecordDockerNetwork(CadvisorInternalNetwork, false)
				}
				if compName == Versions.Cadvisor.Name && !unitBackup.Existed {
					rb.RecordDockerContainer(Versions.Cadvisor.ServiceName, false)
				}
			}

			switch comp.Name {
			case Versions.NodeExporter.Name:
				recordPreInstallRollback(comp.Name, comp.ServiceName)
				st, err := runner.installNodeExporter(ctx, plan.System, opts, logger)
				if err != nil {
					rb.Rollback(ctx, logger)
					return nil, fmt.Errorf("install Node Exporter: %w", err)
				}
				statuses = append(statuses, st)
				serviceNames = append(serviceNames, st.ServiceName+".service")
			case "Docker API Proxy":
				recordPreInstallRollback(comp.Name, comp.ServiceName)
				st, err := runner.installDockerProxy(ctx, plan.System, opts, logger)
				if err != nil {
					rb.Rollback(ctx, logger)
					return nil, fmt.Errorf("install Docker API Proxy: %w", err)
				}
				statuses = append(statuses, st)
				serviceNames = append(serviceNames, st.ServiceName+".service")
			case Versions.Cadvisor.Name:
				recordPreInstallRollback(comp.Name, comp.ServiceName)
				st, err := runner.installCadvisor(ctx, plan.System, opts, logger)
				if err != nil {
					rb.Rollback(ctx, logger)
					return nil, fmt.Errorf("install cAdvisor: %w", err)
				}
				statuses = append(statuses, st)
				serviceNames = append(serviceNames, st.ServiceName+".service")
			case Versions.ProcessExporter.Name:
				recordPreInstallRollback(comp.Name, comp.ServiceName)
				st, err := runner.installProcessExp(ctx, plan.System, opts, logger)
				if err != nil {
					rb.Rollback(ctx, logger)
					return nil, fmt.Errorf("install Process Exporter: %w", err)
				}
				statuses = append(statuses, st)
				serviceNames = append(serviceNames, st.ServiceName+".service")
			case Versions.PortViewer.Name:
				recordPreInstallRollback(comp.Name, comp.ServiceName)
				st, err := runner.installPortViewer(ctx, plan.System, opts, comp.ListenAddr, logger)
				if err != nil {
					rb.Rollback(ctx, logger)
					return nil, fmt.Errorf("install Port Viewer: %w", err)
				}
				statuses = append(statuses, st)
				serviceNames = append(serviceNames, st.ServiceName+".service")
			case Versions.Prometheus.Name:
				recordPreInstallRollback(comp.Name, comp.ServiceName)
				st, err := runner.installPrometheus(ctx, plan.System, plan.ScrapeTargets, opts, logger)
				if err != nil {
					rb.Rollback(ctx, logger)
					return nil, fmt.Errorf("install Prometheus: %w", err)
				}
				statuses = append(statuses, st)
				serviceNames = append(serviceNames, st.ServiceName+".service")
			default:
				rb.Rollback(ctx, logger)
				return nil, fmt.Errorf("unknown planned component %q", comp.Name)
			}
		}

		for _, st := range statuses {
			if !st.Verified {
				rb.Rollback(ctx, logger)
				return nil, fmt.Errorf("component %s service/endpoint verification did not complete", st.Name)
			}
		}
		if runner.inspectJournaldStatus != nil {
			runner.inspectJournaldStatus(serviceNames, logger, out)
		}
		clog.Success("All %d component(s) installed and verified", len(statuses))
		return statuses, nil

	default:
		return nil, fmt.Errorf("unsupported execution mode: %d", mode)
	}
}

func renderDryRunPlan(plan *InstallPlan, out io.Writer, logger *logging.Logger) {
	RenderPlanDetails(plan, "DRY RUN - Planned Installation Operations", out)

	if logger == nil {
		return
	}
	clog := logger.WithComponent("dry-run")

	allWarnings := collectPlanWarnings(plan)
	for _, w := range allWarnings {
		clog.Warn("%s", w)
	}
	if plan.Precheck != nil {
		for _, pc := range plan.Precheck.PortChecks {
			clog.Info("Pre-check port %s (%s): %s", pc.Address, pc.Component, pc.Status)
		}
		for _, dc := range plan.Precheck.DiskChecks {
			if dc.Known {
				clog.Info("Pre-check disk %s: %.2f GiB available", dc.Path, float64(dc.AvailableBytes)/(1024*1024*1024))
			}
		}
		for _, c := range plan.Precheck.Conflicts {
			clog.Error("Pre-check conflict (plan BLOCKED): %s", c)
		}
	}

	dirLabels := make([]string, 0, len(plan.Directories))
	for _, d := range plan.Directories {
		dirLabels = append(dirLabels, fmt.Sprintf("%s (%s:%s %04o)", d.Path, d.Owner, d.Group, d.Mode))
	}
	clog.DryRun("Would create directories: %s", strings.Join(dirLabels, ", "))
	if len(plan.ServiceAccounts) > 0 {
		clog.DryRun("Would create unprivileged service accounts: %s", strings.Join(plan.ServiceAccounts, ", "))
	}

	for _, c := range plan.Components {
		compLog := logger.WithComponent(componentLogName(c.Name))
		if c.ImageRef != "" {
			if c.Runtime != "" {
				compLog.DryRun("Would pull pinned image %s (%s) via %s", c.ImageRef, c.Version, c.Runtime)
			} else {
				compLog.DryRun("Cannot pull pinned image %s (%s): container runtime unavailable", c.ImageRef, c.Version)
			}
		} else if c.ArchiveURL != "" {
			compLog.DryRun("Would download %s %s (%s) from %s", c.Name, c.Version, c.TargetArch, c.ArchiveURL)
			compLog.DryRun("Would verify SHA256 checksum from %s", c.ChecksumsURL)
			compLog.DryRun("Would install binaries (root:root 0755): %s", strings.Join(c.Binaries, ", "))
		} else if len(c.Binaries) > 0 {
			compLog.DryRun("Would install prebuilt binaries (root:root 0755): %s", strings.Join(c.Binaries, ", "))
		}
		if len(c.ConfigFiles) > 0 {
			compLog.DryRun("Would configure %s (root:root 0644): %s", c.Name, strings.Join(c.ConfigFiles, ", "))
		} else {
			compLog.DryRun("Authoritative config for %s is systemd unit (root:root 0644): %s", c.Name, c.ServiceUnitPath)
		}
		if c.Retention != "" {
			compLog.DryRun("Would configure retention: %s", c.Retention)
		}
		compLog.DryRun("Would configure ExecStart: %s", c.ExecCommand)
		compLog.DryRun("Would apply security settings: %s", strings.Join(c.SecuritySettings, "; "))
	}

	promLog := logger.WithComponent("prometheus")
	for _, t := range plan.ScrapeTargets {
		promLog.DryRun("Would configure scrape job %q (host=%s, exporter=%s) -> %s",
			t.JobName, plan.HostLabel, t.Exporter, strings.Join(t.Targets, ", "))
	}

	var units, services []string
	for _, c := range plan.Components {
		units = append(units, c.ServiceUnitPath)
		services = append(services, c.ServiceName)
	}
	sysLog := logger.WithComponent("systemd")
	sysLog.DryRun("Would create and enable systemd services at boot (journald logging): %s", strings.Join(units, ", "))
	sysLog.DryRun("Would start monitoring services: %s", strings.Join(services, ", "))
	if plan.Blocked {
		clog.Warn("Plan status: BLOCKED (normal mode would stop before modifying host)")
	}
	clog.Info("No host modifications performed")
}

func componentLogName(name string) string {
	switch name {
	case Versions.NodeExporter.Name:
		return "node_exporter"
	case Versions.Cadvisor.Name:
		return "cadvisor"
	case Versions.ProcessExporter.Name:
		return "process_exporter"
	case Versions.PortViewer.Name:
		return "port_viewer"
	case Versions.Prometheus.Name:
		return "prometheus"
	default:
		return "loader"
	}
}

// RenderPlanDetails writes the complete structured installation plan and pre-checks to out.
func RenderPlanDetails(plan *InstallPlan, title string, out io.Writer) {
	if out == nil {
		out = os.Stdout
	}
	planStatus := "READY"
	if plan.Blocked {
		planStatus = "BLOCKED (resolve conflicts before normal installation)"
	}

	fmt.Fprintf(out, "\n============================================================\n")
	fmt.Fprintf(out, "  %s\n", title)
	fmt.Fprintf(out, "============================================================\n")
	fmt.Fprintf(out, "Plan Status         : %s\n", planStatus)
	fmt.Fprintf(out, "Target Architecture : linux/%s\n", plan.TargetArch)
	fmt.Fprintf(out, "Host Label          : %s\n", plan.HostLabel)
	fmt.Fprintf(out, "Service Accounts    : %s\n", strings.Join(plan.ServiceAccounts, ", "))
	fmt.Fprintf(out, "Init System         : %s", plan.InitSystem)
	if !plan.InitSupported {
		fmt.Fprintf(out, " (WARNING: normal installation requires systemd)")
	}
	fmt.Fprintln(out)

	fmt.Fprintf(out, "\nSelected Supported Features:\n")
	for _, f := range plan.SupportedFeatures {
		fmt.Fprintf(out, "  [x] %s\n", f)
	}

	if len(plan.UnsupportedFeatures) > 0 {
		fmt.Fprintf(out, "\nUnavailable / Unsupported Features (skipped):\n")
		for _, f := range plan.UnsupportedFeatures {
			fmt.Fprintf(out, "  [!] %s\n", f)
		}
	}

	fmt.Fprintf(out, "\nDirectories, Ownership & Permissions:\n")
	for _, d := range plan.Directories {
		fmt.Fprintf(out, "  - %-42s owner=%s:%s mode=%04o\n", d.Path, d.Owner, d.Group, d.Mode)
	}

	if len(plan.InternalNetworks) > 0 {
		fmt.Fprintf(out, "\nInternal Docker Networks (idempotent):\n")
		for _, n := range plan.InternalNetworks {
			fmt.Fprintf(out, "  - %s (docker network create --internal %s)\n", n, n)
		}
	}

	fmt.Fprintf(out, "\nComponents:\n")
	for _, c := range plan.Components {
		bootStatus := "disabled"
		if c.EnabledAtBoot {
			bootStatus = "enabled (WantedBy=multi-user.target, journald logging)"
		}
		fmt.Fprintf(out, "  - %s %s (%s)\n", c.Name, c.Version, c.TargetArch)
		fmt.Fprintf(out, "      Purpose         : %s\n", c.Purpose)
		fmt.Fprintf(out, "      Install Method  : %s\n", c.InstallMethod)
		fmt.Fprintf(out, "      Upstream Source : %s\n", c.UpstreamSource)
		if c.ImageRef != "" {
			fmt.Fprintf(out, "      Image Ref       : %s\n", c.ImageRef)
		}
		if c.ArchiveURL != "" {
			fmt.Fprintf(out, "      Archive URL     : %s\n", c.ArchiveURL)
			fmt.Fprintf(out, "      Checksums URL   : %s\n", c.ChecksumsURL)
		}
		if len(c.Binaries) > 0 {
			fmt.Fprintf(out, "      Binaries        : %s (owner=root:root mode=0755)\n", strings.Join(c.Binaries, ", "))
		}
		if len(c.Mounts) > 0 {
			fmt.Fprintf(out, "      Host Mounts     : %s\n", strings.Join(c.Mounts, ", "))
		}
		if len(c.ConfigFiles) > 0 {
			fmt.Fprintf(out, "      Config Files    : %s (owner=root:root mode=0644)\n", strings.Join(c.ConfigFiles, ", "))
		} else {
			fmt.Fprintf(out, "      Config Source   : %s (single authoritative systemd unit)\n", c.ServiceUnitPath)
		}
		if c.DataDir != "" {
			fmt.Fprintf(out, "      Data Directory  : %s (owner=%s:%s mode=0750)\n", c.DataDir, c.ServiceAccount, c.ServiceAccount)
		}
		if c.Retention != "" {
			fmt.Fprintf(out, "      Retention       : %s\n", c.Retention)
		}
		fmt.Fprintf(out, "      Systemd Unit    : %s\n", c.ServiceUnitPath)
		fmt.Fprintf(out, "      Service Name    : %s\n", c.ServiceName)
		fmt.Fprintf(out, "      Boot Startup    : %s\n", bootStatus)
		fmt.Fprintf(out, "      Service Account : %s\n", c.ServiceAccount)
		fmt.Fprintf(out, "      ExecStart       : %s\n", c.ExecCommand)
		fmt.Fprintf(out, "      Security        : %s\n", strings.Join(c.SecuritySettings, "; "))
		fmt.Fprintf(out, "      Listen Port     : %s\n", c.ListenAddr)
		fmt.Fprintf(out, "      Health Check    : %s\n", c.HealthURL)
	}

	fmt.Fprintf(out, "\nPrometheus Scrape Targets:\n")
	for _, t := range plan.ScrapeTargets {
		fmt.Fprintf(out, "  - %s -> %s [labels: exporter=%s, host=%s]\n",
			t.JobName, strings.Join(t.Targets, ", "), t.Exporter, plan.HostLabel)
	}

	if plan.Precheck != nil {
		fmt.Fprintf(out, "\nPre-Installation Checks:\n")
		fmt.Fprintf(out, "  Permissions       : running_as_root=%v\n", plan.Precheck.RunningAsRoot)
		if plan.Precheck.RuntimeSummary != "" {
			fmt.Fprintf(out, "  Container Runtime : %s\n", plan.Precheck.RuntimeSummary)
		}
		if plan.Precheck.ProcNotes != "" {
			fmt.Fprintf(out, "  Process Visibility: %s\n", plan.Precheck.ProcNotes)
		}
		fmt.Fprintf(out, "  Port Checks:\n")
		for _, pc := range plan.Precheck.PortChecks {
			fmt.Fprintf(out, "    - %-14s (%s): %s\n", pc.Address, pc.Component, pc.Status)
		}
		if len(plan.Precheck.DiskChecks) > 0 {
			fmt.Fprintf(out, "  Disk Space Estimates:\n")
			for _, dc := range plan.Precheck.DiskChecks {
				if dc.Known {
					fmt.Fprintf(out, "    - %-32s %.2f GiB available (min %.0f MiB)\n",
						dc.Path+":", float64(dc.AvailableBytes)/(1024*1024*1024), float64(dc.MinimumBytes)/(1024*1024))
				} else {
					fmt.Fprintf(out, "    - %-32s unavailable\n", dc.Path+":")
				}
			}
		}
		fmt.Fprintf(out, "  Existing Installations, Configs & Data:\n")
		for _, art := range plan.Precheck.Artifacts {
			fmt.Fprintf(out, "    - %-24s %s -> %s\n", art.Name+":", art.Path, art.Detail)
		}
		if len(plan.Precheck.Conflicts) > 0 {
			fmt.Fprintf(out, "  Blocking Conflicts (plan BLOCKED for normal installation):\n")
			for _, c := range plan.Precheck.Conflicts {
				fmt.Fprintf(out, "    [CONFLICT] %s\n", c)
			}
		} else {
			fmt.Fprintf(out, "  Conflicts: none detected\n")
		}
	}

	if len(plan.RollbackActions) > 0 {
		fmt.Fprintf(out, "\nRollback & Cleanup Policy:\n")
		for _, r := range plan.RollbackActions {
			fmt.Fprintf(out, "  - %s\n", r)
		}
	}

	if allWarnings := collectPlanWarnings(plan); len(allWarnings) > 0 {
		fmt.Fprintf(out, "\nWarnings:\n")
		for _, w := range allWarnings {
			fmt.Fprintf(out, "  ! %s\n", w)
		}
	}
	fmt.Fprintf(out, "============================================================\n")
}

func dirExists(path string) bool {
	info, err := os.Stat(path)
	return err == nil && info.IsDir()
}

func fileExists(path string) bool {
	info, err := os.Stat(path)
	return err == nil && !info.IsDir()
}

func collectPlanWarnings(plan *InstallPlan) []string {
	var all []string
	all = append(all, plan.Warnings...)
	if plan.Precheck != nil {
		all = append(all, plan.Precheck.Warnings...)
	}
	return all
}
