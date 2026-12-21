package loader

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"server-monitoring/setup/detector"
	"server-monitoring/setup/logging"
)

const prometheusMarker = "# Managed by Server Monitoring Setup"

// Backwards-compatible constants backed by the central Versions configuration.
var (
	PrometheusVersion       = Versions.Prometheus.Version
	PrometheusVersionLabel  = Versions.Prometheus.Label
	PrometheusRetentionTime = Versions.RetentionTime
	PrometheusListenAddr    = Versions.Prometheus.ListenAddr
	PrometheusServiceName   = Versions.Prometheus.ServiceName
)

// ScrapeTarget represents a Prometheus scrape job and its static targets.
type ScrapeTarget struct {
	JobName  string
	Exporter string
	Targets  []string
}

// PrometheusTargetDetail represents a single active or dropped target from /api/v1/targets.
type PrometheusTargetDetail struct {
	Labels             map[string]string `json:"labels"`
	DiscoveredLabels   map[string]string `json:"discoveredLabels,omitempty"`
	ScrapePool         string            `json:"scrapePool,omitempty"`
	ScrapeURL          string            `json:"scrapeUrl,omitempty"`
	GlobalURL          string            `json:"globalUrl,omitempty"`
	LastError          string            `json:"lastError,omitempty"`
	LastScrape         string            `json:"lastScrape,omitempty"`
	LastScrapeDuration float64           `json:"lastScrapeDuration,omitempty"`
	Health             string            `json:"health,omitempty"`
	ScrapeInterval     string            `json:"scrapeInterval,omitempty"`
	ScrapeTimeout      string            `json:"scrapeTimeout,omitempty"`
}

type prometheusTargetsResponse struct {
	Status string `json:"status"`
	Data   struct {
		ActiveTargets  []PrometheusTargetDetail `json:"activeTargets"`
		DroppedTargets []PrometheusTargetDetail `json:"droppedTargets"`
	} `json:"data"`
}

// InstallPrometheus downloads (if not already installed at the pinned version),
// verifies via SHA256, installs, configures scrape targets, validates config with promtool,
// starts Prometheus on localhost, and verifies all expected targets reach the UP state.
func InstallPrometheus(ctx context.Context, sysInfo *detector.SystemInfo, scrapeTargets []ScrapeTarget, opts InstallOptions, logger *logging.Logger) (ComponentStatus, error) {
	rel := Versions.Prometheus
	clog := logger.WithComponent("prometheus")
	configPath := filepath.Join(opts.Paths.ConfigDir, "prometheus", "prometheus.yml")
	dataPath := filepath.Join(opts.Paths.DataDir, "prometheus")
	status := ComponentStatus{
		Name:        rel.Name,
		Version:     rel.Label,
		BinaryPath:  filepath.Join(opts.Paths.BinDir(), "prometheus"),
		ConfigPath:  configPath,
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
	if err := os.MkdirAll(dataPath, 0o750); err != nil {
		return status, fmt.Errorf("create Prometheus data directory %q: %w", dataPath, err)
	}
	clog.Info("Ensured Prometheus data directory exists (existing data preserved): %s", dataPath)

	if !opts.SkipServiceControl {
		if err := EnsureSystemUser(rel.ServiceAccount, logger); err != nil {
			return status, err
		}
	}

	promtoolPath := filepath.Join(opts.Paths.BinDir(), "promtool")
	if IsBinaryVersionInstalled(status.BinaryPath, rel.Version) && IsBinaryVersionInstalled(promtoolPath, rel.Version) {
		status.AlreadyExists = true
		clog.Info("%s %s already installed at %s; skipping download", rel.Name, rel.Label, status.BinaryPath)
	} else {
		if err := InstallBinaryArchive(ctx, "prometheus", rel, "prometheus", sysInfo.Arch, []string{"prometheus", "promtool"}, opts, logger); err != nil {
			return status, err
		}
	}

	hostLabel := "localhost"
	if sysInfo != nil && sysInfo.Hostname != "" && sysInfo.Hostname != "unknown" {
		hostLabel = sysInfo.Hostname
	}
	effectiveTargets := ensurePrometheusSelfTarget(scrapeTargets)
	promConfig := RenderPrometheusConfig(hostLabel, effectiveTargets)
	_, _, suggestedPath, err := WriteManagedFile(configPath, promConfig, prometheusMarker, 0o644, opts.AllowConfigBackup, logger)
	if err != nil {
		return status, err
	}
	if suggestedPath != "" {
		clog.Warn("Prometheus user config at %s was not overwritten; review %s to ensure scrape targets are included", configPath, suggestedPath)
	} else {
		for _, tgt := range effectiveTargets {
			clog.Info("Configured Prometheus scrape job %q -> %s", tgt.JobName, strings.Join(tgt.Targets, ", "))
		}
	}

	if err := ValidatePrometheusConfig(ctx, promtoolPath, configPath, logger); err != nil {
		return status, err
	}

	unitPath := filepath.Join(opts.Paths.SystemdDir, rel.ServiceName+".service")
	unitContent := RenderPrometheusUnit(opts.Paths, configPath, dataPath)
	if _, _, _, err := WriteManagedFile(unitPath, unitContent, prometheusMarker, 0o644, opts.AllowConfigBackup, logger); err != nil {
		return status, err
	}

	if !opts.SkipServiceControl {
		if err := EnsureOwnership(status.BinaryPath, RootOwner, false, logger); err != nil {
			return status, err
		}
		if err := EnsureOwnership(promtoolPath, RootOwner, false, logger); err != nil {
			return status, err
		}
		if err := EnsureOwnership(filepath.Dir(configPath), RootOwner, true, logger); err != nil {
			return status, err
		}
		if err := EnsureOwnership(dataPath, rel.ServiceAccount, true, logger); err != nil {
			return status, err
		}
		if err := EnableAndStartSystemdService(rel.ServiceName+".service", true, logger); err != nil {
			return status, err
		}
		if err := VerifySystemdServiceActive(rel.ServiceName + ".service"); err != nil {
			return status, err
		}

		readyURL := fmt.Sprintf("http://%s/-/ready", rel.ListenAddr)
		if err := VerifyHTTPEndpoint(ctx, opts.HTTPClient, readyURL, "Prometheus", logger); err != nil {
			return status, err
		}

		expectedJobs := make([]string, 0, len(effectiveTargets))
		for _, tgt := range effectiveTargets {
			if len(tgt.Targets) > 0 {
				expectedJobs = append(expectedJobs, tgt.JobName)
			}
		}
		targetsURL := fmt.Sprintf("http://%s/api/v1/targets", rel.ListenAddr)
		if err := VerifyPrometheusTargetsUP(ctx, opts.HTTPClient, targetsURL, expectedJobs, logger); err != nil {
			return status, err
		}
		status.Verified = true
		clog.Success("%s %s active and all %d scrape target(s) UP", rel.Name, rel.Label, len(expectedJobs))
	}

	return status, nil
}

// ValidatePrometheusConfig validates prometheus.yml using promtool check config.
func ValidatePrometheusConfig(ctx context.Context, promtoolPath, configPath string, logger *logging.Logger) error {
	if _, err := os.Stat(promtoolPath); err != nil {
		return fmt.Errorf("promtool binary not found at %q: %w", promtoolPath, err)
	}
	vCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	clog := logger.WithComponent("promtool")
	out, err := RunCommandStreamed(vCtx, clog, promtoolPath, "check", "config", configPath)
	if err != nil {
		return fmt.Errorf("promtool config validation failed for %s: %w\n%s", configPath, err, strings.TrimSpace(out))
	}
	clog.Success("Validated Prometheus configuration: %s", configPath)
	return nil
}

// VerifyPrometheusTargetsUP polls Prometheus's /api/v1/targets endpoint until every
// expected job is discovered and reaches health="up".
func VerifyPrometheusTargetsUP(ctx context.Context, client *http.Client, targetsURL string, expectedJobs []string, logger *logging.Logger) error {
	clog := logger.WithComponent("healthcheck")
	deadline := time.Now().Add(30 * time.Second)
	var lastErr error

	for {
		reqCtx, cancel := context.WithTimeout(ctx, 4*time.Second)
		req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, targetsURL, nil)
		if err == nil {
			resp, doErr := client.Do(req)
			if doErr != nil {
				lastErr = doErr
			} else {
				body, readErr := io.ReadAll(io.LimitReader(resp.Body, 2*1024*1024))
				_ = resp.Body.Close()
				if readErr != nil {
					lastErr = readErr
				} else if resp.StatusCode != http.StatusOK {
					lastErr = fmt.Errorf("HTTP %d from %s", resp.StatusCode, targetsURL)
				} else {
					ok, errMsg := evaluateTargetsPayload(body, expectedJobs)
					if ok {
						cancel()
						if clog != nil {
							clog.Success("All Prometheus targets verified UP: %s", strings.Join(expectedJobs, ", "))
						}
						return nil
					}
					lastErr = fmt.Errorf("%s", errMsg)
				}
			}
		} else {
			lastErr = err
		}
		cancel()

		if time.Now().After(deadline) {
			if clog != nil {
				clog.Error("Prometheus target health check failed: %v", lastErr)
			}
			return fmt.Errorf("prometheus target verification failed at %s: %w", targetsURL, lastErr)
		}

		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(750 * time.Millisecond):
		}
	}
}

func evaluateTargetsPayload(body []byte, expectedJobs []string) (bool, string) {
	var parsed prometheusTargetsResponse
	if err := json.Unmarshal(body, &parsed); err != nil {
		return false, fmt.Sprintf("decode targets JSON: %v", err)
	}
	if parsed.Status != "success" {
		return false, fmt.Sprintf("targets API returned status %q", parsed.Status)
	}

	type jobState struct {
		found bool
		up    bool
		info  string
	}
	states := make(map[string]jobState, len(expectedJobs))
	for _, tgt := range parsed.Data.ActiveTargets {
		job := tgt.Labels["job"]
		cur := states[job]
		cur.found = true
		if strings.EqualFold(tgt.Health, "up") {
			cur.up = true
			cur.info = fmt.Sprintf("%s=up", tgt.ScrapeURL)
		} else {
			cur.info = fmt.Sprintf("%s=%s (%s)", tgt.ScrapeURL, tgt.Health, tgt.LastError)
		}
		states[job] = cur
	}

	var problems []string
	for _, job := range expectedJobs {
		st, exists := states[job]
		if !exists || !st.found {
			problems = append(problems, fmt.Sprintf("%s: not discovered", job))
			continue
		}
		if !st.up {
			problems = append(problems, fmt.Sprintf("%s: %s", job, st.info))
		}
	}
	if len(problems) > 0 {
		return false, strings.Join(problems, "; ")
	}
	return true, ""
}

// BuildScrapeTargets constructs the authoritative Prometheus scrape targets list
// from the requested components, always including Prometheus self-monitoring.
func BuildScrapeTargets(req PlanRequest) []ScrapeTarget {
	var targets []ScrapeTarget
	if req.EnablePrometheus {
		targets = append(targets, ScrapeTarget{
			JobName:  "prometheus",
			Exporter: "prometheus",
			Targets:  []string{Versions.Prometheus.ListenAddr},
		})
	}
	if req.EnableNodeExporter {
		targets = append(targets, ScrapeTarget{
			JobName:  "node_exporter",
			Exporter: "node_exporter",
			Targets:  []string{Versions.NodeExporter.ListenAddr},
		})
	}
	if req.EnableCadvisor {
		targets = append(targets, ScrapeTarget{
			JobName:  "cadvisor",
			Exporter: "cadvisor",
			Targets:  []string{Versions.Cadvisor.ListenAddr},
		})
	}
	if req.EnableProcessExporter {
		targets = append(targets, ScrapeTarget{
			JobName:  "process_exporter",
			Exporter: "process_exporter",
			Targets:  []string{Versions.ProcessExporter.ListenAddr},
		})
	}
	if req.EnablePortViewer {
		targets = append(targets, ScrapeTarget{
			JobName:  "port-viewer",
			Exporter: "port_viewer",
			Targets:  []string{Versions.PortViewer.ListenAddr},
		})
	}
	return targets
}

func ensurePrometheusSelfTarget(targets []ScrapeTarget) []ScrapeTarget {
	for _, t := range targets {
		if t.JobName == "prometheus" {
			return targets
		}
	}
	out := make([]ScrapeTarget, 0, len(targets)+1)
	out = append(out, ScrapeTarget{
		JobName:  "prometheus",
		Exporter: "prometheus",
		Targets:  []string{Versions.Prometheus.ListenAddr},
	})
	out = append(out, targets...)
	return out
}

// RenderPrometheusConfig generates prometheus.yml strictly from the provided targets
// slice with consistent host and exporter labels.
func RenderPrometheusConfig(hostLabel string, targets []ScrapeTarget) string {
	if strings.TrimSpace(hostLabel) == "" {
		hostLabel = "localhost"
	}
	var b strings.Builder
	b.WriteString(prometheusMarker + "\n")
	b.WriteString("global:\n")
	b.WriteString("  scrape_interval: 15s\n")
	b.WriteString("  evaluation_interval: 15s\n\n")
	b.WriteString("scrape_configs:\n")

	first := true
	for _, t := range targets {
		if len(t.Targets) == 0 {
			continue
		}
		if !first {
			b.WriteString("\n")
		}
		first = false
		exporterLabel := t.Exporter
		if exporterLabel == "" {
			exporterLabel = t.JobName
		}
		b.WriteString(fmt.Sprintf("  - job_name: %q\n", t.JobName))
		b.WriteString("    static_configs:\n")
		quoted := make([]string, 0, len(t.Targets))
		for _, addr := range t.Targets {
			quoted = append(quoted, fmt.Sprintf("%q", addr))
		}
		b.WriteString(fmt.Sprintf("      - targets: [%s]\n", strings.Join(quoted, ", ")))
		b.WriteString("        labels:\n")
		b.WriteString(fmt.Sprintf("          exporter: %q\n", exporterLabel))
		b.WriteString(fmt.Sprintf("          host: %q\n", hostLabel))
	}
	return b.String()
}

// PrometheusExecCommand returns the exact Prometheus command line and arguments executed by systemd.
func PrometheusExecCommand(paths Paths, configPath, dataPath string) string {
	return fmt.Sprintf("%s/prometheus --config.file=%s --storage.tsdb.path=%s --storage.tsdb.retention.time=%s --web.listen-address=%s",
		paths.BinDir(), configPath, dataPath, Versions.RetentionTime, Versions.Prometheus.ListenAddr)
}

// PrometheusSecuritySettings returns the systemd hardening directives applied to Prometheus.
func PrometheusSecuritySettings(dataPath string) []string {
	return []string{
		"NoNewPrivileges=true",
		"ProtectSystem=strict",
		"ReadWritePaths=" + dataPath,
		"ProtectHome=read-only",
		"PrivateTmp=true",
	}
}

// RenderPrometheusUnit renders the systemd unit file for Prometheus.
func RenderPrometheusUnit(paths Paths, configPath, dataPath string) string {
	rel := Versions.Prometheus
	return fmt.Sprintf(`%s
[Unit]
Description=Server Monitoring Prometheus
Documentation=https://prometheus.io/docs/introduction/overview/
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=%s
Group=%s
ExecStart=%s/prometheus \
  --config.file=%s \
  --storage.tsdb.path=%s \
  --storage.tsdb.retention.time=%s \
  --web.listen-address=%s
ExecReload=/bin/kill -HUP $MAINPID
Restart=on-failure
RestartSec=5s
StandardOutput=journal
StandardError=journal
SyslogIdentifier=%s
%s

[Install]
WantedBy=multi-user.target
`, prometheusMarker, rel.ServiceAccount, rel.ServiceAccount, paths.BinDir(), configPath, dataPath, Versions.RetentionTime, rel.ListenAddr, rel.ServiceName, strings.Join(PrometheusSecuritySettings(dataPath), "\n"))
}
