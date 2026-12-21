package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"server-monitoring/setup/cli"
	"server-monitoring/setup/detector"
	"server-monitoring/setup/loader"
	"server-monitoring/setup/logging"
)

type appConfig struct {
	Mode              loader.ExecutionMode
	AllowConfigBackup bool
	Ports             loader.PortConfig
	ShowHelp          bool
}

func main() {
	cfg, err := parseArgs(os.Args[1:], os.Stderr)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		os.Exit(2)
	}
	if cfg.ShowHelp {
		return
	}

	if err := run(cfg); err != nil {
		fmt.Fprintf(os.Stderr, "\nSetup failed: %v\n", err)
		os.Exit(1)
	}
}

func parseArgs(args []string, out io.Writer) (appConfig, error) {
	var cfg appConfig
	var detectOnly bool
	var dryRun bool

	fs := flag.NewFlagSet("server-monitoring", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.BoolVar(&detectOnly, "detect-only", false, "Detect and display host environment information, then exit without modifying the host")
	fs.BoolVar(&dryRun, "dry-run", false, "Run host detection, interactive selection, and installation planning without making host changes")
	fs.BoolVar(&cfg.AllowConfigBackup, "allow-config-backup", false, "Back up and update user-managed configuration files instead of leaving a .suggested file")
	fs.IntVar(&cfg.Ports.NodeExporterPort, "node-exporter-port", 0, "Override Node Exporter TCP port (default 9100)")
	fs.IntVar(&cfg.Ports.PrometheusPort, "prometheus-port", 0, "Override Prometheus TCP port (default 9090)")
	fs.IntVar(&cfg.Ports.CadvisorPort, "cadvisor-port", 0, "Override cAdvisor TCP port (default 8080)")
	fs.IntVar(&cfg.Ports.ProcessExporterPort, "process-exporter-port", 0, "Override Process Exporter TCP port (default 9256)")
	fs.IntVar(&cfg.Ports.PortViewerPort, "port-viewer-port", 0, "Override Port Viewer TCP port (default 9257)")
	fs.BoolVar(&cfg.Ports.AutoAllocate, "auto-allocate-ports", false, "Automatically pick a free alternative localhost port when a default port is occupied")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			printUsage(out)
			cfg.ShowHelp = true
			return cfg, nil
		}
		return cfg, fmt.Errorf("%w (run with --help for usage)", err)
	}

	if fs.NArg() > 0 {
		return cfg, fmt.Errorf("unexpected argument(s): %s (run with --help for usage)", strings.Join(fs.Args(), " "))
	}

	if detectOnly && dryRun {
		return cfg, errors.New("--detect-only and --dry-run are mutually exclusive; specify only one mode")
	}

	switch {
	case detectOnly:
		cfg.Mode = loader.ModeDetectOnly
	case dryRun:
		cfg.Mode = loader.ModeDryRun
	default:
		cfg.Mode = loader.ModeNormal
	}

	return cfg, nil
}

func printUsage(out io.Writer) {
	if out == nil {
		out = os.Stdout
	}
	fmt.Fprintf(out, `%s v%s

Usage:
  server-monitoring [OPTIONS]

Execution Modes:
  (default)       Normal mode: detects host, prompts for monitoring capabilities,
                  plans installation, installs verified exporters (Node Exporter,
                  cAdvisor, Process Exporter) and Prometheus, configures scraping,
                  validates config with promtool, and starts systemd services (requires root).
  --detect-only   Detect-only mode: inspects OS, distribution, architecture, kernel,
                  CPU, RAM, init system, cgroups, container runtimes, procfs visibility,
                  and filesystems, logs results, prints the host report, and exits.
  --dry-run       Dry-run mode: runs host detection, interactive monitoring selection,
                  pre-installation checks, and full installation planning, then displays
                  all planned actions without modifying the host.
  --help, -h      Show this help message and exit.

Options:
  --allow-config-backup
                  Back up and replace user-managed configuration files instead of
                  preserving them and writing a .suggested file.
  --node-exporter-port <port>
                  Override Node Exporter TCP port (default 9100).
  --prometheus-port <port>
                  Override Prometheus TCP port (default 9090).
  --cadvisor-port <port>
                  Override cAdvisor TCP port (default 8080).
  --process-exporter-port <port>
                  Override Process Exporter TCP port (default 9256).
  --port-viewer-port <port>
                  Override Port Viewer TCP port (default 9257).
  --auto-allocate-ports
                  Select a safe free alternative localhost port when a requested
                  port is occupied instead of blocking installation.

Note: --detect-only and --dry-run are mutually exclusive.
`, cli.ProductName, cli.ProductVersion)
}

func run(cfg appConfig) error {
	logPath := logging.DefaultLogPath()
	logger, err := logging.New(logPath, os.Stdout)
	if err != nil {
		return fmt.Errorf("initialize logger at %s: %w", logPath, err)
	}
	defer func() {
		logger.Info("Setup exiting")
		_ = logger.Close()
	}()

	dlog := logger.WithComponent("detector")
	plog := logger.WithComponent("planner")

	logger.Info("%s v%s started (log file: %s)", cli.ProductName, cli.ProductVersion, logPath)
	logger.Info("Execution mode: %s", cfg.Mode.String())
	dlog.Info("Detecting Linux environment")

	sysInfo, err := detector.Detect()
	if err != nil {
		dlog.Error("Host detection failed: %v", err)
		return err
	}
	dlog.Info("Host detection completed")
	logDetectionResults(dlog, sysInfo)

	menu := cli.NewMenu(os.Stdin, os.Stdout, logger)
	menu.DisplaySystemInfo(sysInfo)

	ctx := context.Background()
	opts := loader.DefaultInstallOptions()
	opts.AllowConfigBackup = cfg.AllowConfigBackup
	if cfg.Ports.BindHost != "" || cfg.Ports.NodeExporterPort != 0 || cfg.Ports.PrometheusPort != 0 || cfg.Ports.CadvisorPort != 0 || cfg.Ports.ProcessExporterPort != 0 || cfg.Ports.PortViewerPort != 0 || cfg.Ports.AutoAllocate {
		if cfg.Ports.BindHost == "" {
			cfg.Ports.BindHost = opts.Ports.BindHost
		}
		if cfg.Ports.MaxSearchOffset == 0 {
			cfg.Ports.MaxSearchOffset = opts.Ports.MaxSearchOffset
		}
		opts.Ports = cfg.Ports
	}

	if cfg.Mode == loader.ModeDetectOnly {
		if _, err := loader.ExecutePlan(ctx, nil, cfg.Mode, opts, os.Stdout, logger); err != nil {
			return err
		}
		logger.Info("No host modifications performed")
		return nil
	}

	sel, err := menu.PromptSelections(sysInfo)
	if err != nil {
		logger.Error("CLI selection failed: %v", err)
		return err
	}
	if sel.Cancelled {
		logger.Info("Setup cancelled by user")
		fmt.Println("Setup cancelled. No changes were made.")
		return nil
	}

	if sel.Container {
		profile, allowed, cancelled, consentErr := menu.PromptCadvisorSecurityProfile(sysInfo, cfg.Mode == loader.ModeDryRun)
		if consentErr != nil {
			logger.Error("cAdvisor security profile prompt failed: %v", consentErr)
			return consentErr
		}
		if cancelled {
			logger.Info("Setup cancelled during cAdvisor security profile prompt")
			fmt.Println("Setup cancelled. No changes were made.")
			return nil
		}
		sel.CadvisorProfile = profile
		opts.CadvisorProfile = profile
		if allowed {
			sel.ContainerConsentGranted = true
		} else {
			sel.ContainerConsentDenied = true
		}
	}

	logger.Info("Monitoring selection completed")
	if approved := sel.SupportedFeatures(); len(approved) > 0 {
		logger.Info("Approved monitoring capabilities: %s", strings.Join(approved, ", "))
	}
	if sel.ContainerConsentDenied {
		logger.Info("Container Monitoring (cAdvisor) denied by user; skipped completely")
	}

	if !sel.HasApprovedComponents() {
		fmt.Println("\nNo approved monitoring components remain to install (cAdvisor was denied and no other features were selected).")
		fmt.Println("No host modifications were performed.")
		logger.Info("Empty installation plan after user consent decision; skipping installer")
		logger.Info("No host modifications performed")
		return nil
	}

	plan, err := loader.BuildInstallPlan(sysInfo, sel.ToPlanRequest(sysInfo), opts)
	if err != nil {
		plog.Error("Installation planning failed: %v", err)
		return err
	}
	plog.Info("Installation plan generated (status: blocked=%v, components=%d)", plan.Blocked, len(plan.Components))

	if cfg.Mode == loader.ModeDryRun {
		if _, err := loader.ExecutePlan(ctx, plan, loader.ModeDryRun, opts, os.Stdout, logger); err != nil {
			logger.Error("Dry-run failed: %v", err)
			return err
		}
		return nil
	}

	confirmed, err := menu.DisplaySummaryAndConfirm(plan)
	if err != nil {
		logger.Error("Installation aborted before execution: %v", err)
		return err
	}
	if !confirmed {
		fmt.Println("Installation cancelled by user. No system changes were made.")
		return nil
	}

	statuses, err := loader.ExecutePlan(ctx, plan, loader.ModeNormal, opts, os.Stdout, logger)
	if err != nil {
		logger.Error("Installation failed: %v", err)
		return err
	}

	hostLogPath := filepath.Join(opts.Paths.LogDir, "setup.log")
	printFinalStatus(statuses, logPath, hostLogPath)
	logger.Success("Setup completed successfully")
	return nil
}

func logDetectionResults(dlog *logging.ComponentLogger, info *detector.SystemInfo) {
	dlog.Info("Hostname: %s", info.Hostname)
	dlog.Info("Operating system: %s", info.OS)
	dlog.Info("Distribution: %s (id=%s, version=%s)", info.DistroPretty, info.DistroID, info.DistroVersion)
	dlog.Info("Architecture: %s (raw=%s)", info.Arch, info.RawArch)
	dlog.Info("Kernel: %s", info.KernelVersion)
	dlog.Info("CPU cores: %s", info.FormatCPUCores())
	dlog.Info("Total RAM: %s", info.FormatRAM())
	dlog.Info("Init system: %s", info.InitSystem)
	dlog.Info("cgroups version: %s", info.CgroupsVersion)
	dlog.Info("Container runtime: %s", info.Containers.Summary)
	if info.Security.Summary != "" {
		dlog.Info("Security policies: %s", info.Security.Summary)
	}
	if info.ProcFS.Notes != "" {
		dlog.Info("ProcFS visibility: %s", info.ProcFS.Notes)
	}
	if info.FilesystemsKnown {
		dlog.Info("Detected %d relevant filesystem mount(s)", len(info.Filesystems))
	} else {
		dlog.Warn("Filesystem mount information unavailable")
	}
	for _, w := range info.DetectionWarnings {
		dlog.Warn("Detection warning: %s", w)
	}
}

func printFinalStatus(statuses []loader.ComponentStatus, devLogPath, hostLogPath string) {
	fmt.Println("\n============================================================")
	fmt.Println("  Installation Complete - Verified")
	fmt.Println("============================================================")
	for _, st := range statuses {
		state := "Installed & Verified"
		if st.AlreadyExists {
			state = "Already Installed & Verified"
		}
		fmt.Printf("  Component : %s (%s) [%s]\n", st.Name, st.Version, state)
		fmt.Printf("  Artifact  : %s\n", st.BinaryPath)
		fmt.Printf("  Config    : %s\n", st.ConfigPath)
		fmt.Printf("  Service   : %s.service (active)\n", st.ServiceName)
		fmt.Printf("  Endpoint  : http://%s\n\n", st.Endpoint)
	}
	fmt.Printf("  Setup Logs: %s, %s\n", devLogPath, hostLogPath)
	fmt.Println("============================================================")
}
