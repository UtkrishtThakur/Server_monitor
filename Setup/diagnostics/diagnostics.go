package diagnostics

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"time"

	"server-monitoring/setup/detector"
	"server-monitoring/setup/loader"
)

const (
	DefaultLogLines  = 100
	MaxLogLines      = 1000
	MaxResponseBytes = 4 * 1024 * 1024
)

// HostSummary captures non-sensitive host metadata for a future backend/frontend.
type HostSummary struct {
	Hostname       string `json:"hostname"`
	OS             string `json:"os"`
	Distro         string `json:"distro"`
	Arch           string `json:"arch"`
	KernelVersion  string `json:"kernel_version"`
	CPUCores       int    `json:"cpu_cores,omitempty"`
	CPUCoresKnown  bool   `json:"cpu_cores_known"`
	TotalRAMBytes  uint64 `json:"total_ram_bytes,omitempty"`
	TotalRAMKnown  bool   `json:"total_ram_known"`
	InitSystem     string `json:"init_system"`
	CgroupsVersion string `json:"cgroups_version"`
	DockerRunning  bool   `json:"docker_running"`
	PodmanRunning  bool   `json:"podman_running"`
	SecurityPolicy string `json:"security_policy,omitempty"`
}

// ComponentHealth tracks service/process availability separately from Prometheus scrape health.
type ComponentHealth struct {
	Name          string `json:"name"`
	ServiceName   string `json:"service_name"`
	Endpoint      string `json:"endpoint"`
	ServiceActive bool   `json:"service_active"`
	EndpointUp    bool   `json:"endpoint_up"`
	ScrapeHealth  string `json:"scrape_health"` // "up", "down", "unknown", "not_discovered"
	Error         string `json:"error,omitempty"`
}

// TargetDiagnostic preserves Prometheus /api/v1/targets metadata.
type TargetDiagnostic struct {
	Job                string            `json:"job"`
	Exporter           string            `json:"exporter,omitempty"`
	Host               string            `json:"host,omitempty"`
	ScrapeURL          string            `json:"scrape_url"`
	Health             string            `json:"health"`
	LastScrape         string            `json:"last_scrape,omitempty"`
	LastScrapeDuration float64           `json:"last_scrape_duration_seconds,omitempty"`
	ScrapeInterval     string            `json:"scrape_interval,omitempty"`
	ScrapeTimeout      string            `json:"scrape_timeout,omitempty"`
	LastError          string            `json:"last_error,omitempty"`
	Labels             map[string]string `json:"labels,omitempty"`
}

// TargetSnapshot holds active and dropped target diagnostics from Prometheus.
type TargetSnapshot struct {
	CollectedAt    time.Time          `json:"collected_at"`
	ActiveTargets  []TargetDiagnostic `json:"active_targets"`
	DroppedTargets []TargetDiagnostic `json:"dropped_targets,omitempty"`
	TotalActive    int                `json:"total_active"`
	TotalUp        int                `json:"total_up"`
	TotalDown      int                `json:"total_down"`
	TotalDropped   int                `json:"total_dropped"`
	Error          string             `json:"error,omitempty"`
}

// CollectionDiagnostics is the top-level structured snapshot for a future backend.
type CollectionDiagnostics struct {
	Timestamp  time.Time         `json:"timestamp"`
	Host       HostSummary       `json:"host"`
	Components []ComponentHealth `json:"components"`
	Targets    TargetSnapshot    `json:"targets"`
	Errors     []string          `json:"errors,omitempty"`
}

// LogQueryResult holds bounded, secret-redacted journald log lines for a service.
type LogQueryResult struct {
	Service   string   `json:"service"`
	Lines     []string `json:"lines"`
	Truncated bool     `json:"truncated"`
	Available bool     `json:"available"`
	Error     string   `json:"error,omitempty"`
}

// PrometheusQueryResult captures a raw JSON response from Prometheus query / query_range API.
type PrometheusQueryResult struct {
	Status string          `json:"status"`
	Data   json.RawMessage `json:"data,omitempty"`
	Error  string          `json:"error,omitempty"`
}

// DiagnosticsDeps allows injecting HTTP, service checks, and log readers for testing.
type DiagnosticsDeps struct {
	HTTPClient      *http.Client
	IsServiceActive func(unit string) bool
	ReadJournal     func(ctx context.Context, service string, lines int) (string, error)
	Now             func() time.Time
}

func defaultDeps() DiagnosticsDeps {
	return DiagnosticsDeps{
		HTTPClient:      &http.Client{Timeout: 5 * time.Second},
		IsServiceActive: checkUnitActive,
		ReadJournal:     runJournalctl,
		Now:             time.Now,
	}
}

func checkUnitActive(unit string) bool {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "systemctl", "is-active", unit).Output()
	return err == nil && strings.TrimSpace(string(out)) == "active"
}

func runJournalctl(ctx context.Context, service string, lines int) (string, error) {
	if _, err := exec.LookPath("journalctl"); err != nil {
		return "", errors.New("journalctl not available on this host")
	}
	cmd := exec.CommandContext(ctx, "journalctl", "-u", service, "-n", strconv.Itoa(lines), "--no-pager", "-o", "short-iso")
	out, err := cmd.CombinedOutput()
	if err != nil {
		return string(out), fmt.Errorf("journalctl %s: %w", service, err)
	}
	return string(out), nil
}

// SummarizeHost converts detector.SystemInfo into a safe backend-facing HostSummary.
func SummarizeHost(info *detector.SystemInfo) HostSummary {
	if info == nil {
		return HostSummary{Hostname: "unknown", OS: "unknown"}
	}
	return HostSummary{
		Hostname:       info.Hostname,
		OS:             info.OS,
		Distro:         info.DistroPretty,
		Arch:           info.Arch,
		KernelVersion:  info.KernelVersion,
		CPUCores:       info.CPUCores,
		CPUCoresKnown:  info.CPUCoresKnown,
		TotalRAMBytes:  info.TotalRAMBytes,
		TotalRAMKnown:  info.TotalRAMKnown,
		InitSystem:     info.InitSystem,
		CgroupsVersion: info.CgroupsVersion,
		DockerRunning:  info.Containers.DockerDaemonRunning,
		PodmanRunning:  info.Containers.PodmanDaemonRunning,
		SecurityPolicy: info.Security.Summary,
	}
}

// CollectPrometheusTargets fetches and parses Prometheus /api/v1/targets metadata.
func CollectPrometheusTargets(ctx context.Context, client *http.Client, baseURL string) (TargetSnapshot, error) {
	snap := TargetSnapshot{CollectedAt: time.Now().UTC()}
	if client == nil {
		client = &http.Client{Timeout: 5 * time.Second}
	}
	endpoint := strings.TrimRight(baseURL, "/") + "/api/v1/targets"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		snap.Error = err.Error()
		return snap, err
	}
	resp, err := client.Do(req)
	if err != nil {
		snap.Error = fmt.Sprintf("request %s: %v", endpoint, err)
		return snap, errors.New(snap.Error)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		snap.Error = fmt.Sprintf("HTTP %d from %s", resp.StatusCode, endpoint)
		return snap, errors.New(snap.Error)
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, MaxResponseBytes))
	if err != nil {
		snap.Error = fmt.Sprintf("read targets body: %v", err)
		return snap, errors.New(snap.Error)
	}

	var parsed struct {
		Status string `json:"status"`
		Data   struct {
			ActiveTargets  []loader.PrometheusTargetDetail `json:"activeTargets"`
			DroppedTargets []loader.PrometheusTargetDetail `json:"droppedTargets"`
		} `json:"data"`
	}
	if err := json.Unmarshal(body, &parsed); err != nil {
		snap.Error = fmt.Sprintf("decode targets JSON: %v", err)
		return snap, errors.New(snap.Error)
	}
	if parsed.Status != "success" {
		snap.Error = fmt.Sprintf("prometheus targets API returned status %q", parsed.Status)
		return snap, errors.New(snap.Error)
	}

	for _, t := range parsed.Data.ActiveTargets {
		health := strings.ToLower(strings.TrimSpace(t.Health))
		if health == "" {
			health = "unknown"
		}
		td := TargetDiagnostic{
			Job:                t.Labels["job"],
			Exporter:           t.Labels["exporter"],
			Host:               t.Labels["host"],
			ScrapeURL:          t.ScrapeURL,
			Health:             health,
			LastScrape:         t.LastScrape,
			LastScrapeDuration: t.LastScrapeDuration,
			ScrapeInterval:     t.ScrapeInterval,
			ScrapeTimeout:      t.ScrapeTimeout,
			LastError:          t.LastError,
			Labels:             t.Labels,
		}
		snap.ActiveTargets = append(snap.ActiveTargets, td)
		snap.TotalActive++
		if health == "up" {
			snap.TotalUp++
		} else {
			snap.TotalDown++
		}
	}
	for _, t := range parsed.Data.DroppedTargets {
		lbl := t.DiscoveredLabels
		if len(lbl) == 0 {
			lbl = t.Labels
		}
		snap.DroppedTargets = append(snap.DroppedTargets, TargetDiagnostic{
			Job:       lbl["job"],
			ScrapeURL: t.ScrapeURL,
			Health:    "dropped",
			Labels:    lbl,
		})
		snap.TotalDropped++
	}
	return snap, nil
}

// QueryPrometheus executes an instant PromQL query against /api/v1/query.
func QueryPrometheus(ctx context.Context, client *http.Client, baseURL, query string) (PrometheusQueryResult, error) {
	if strings.TrimSpace(query) == "" {
		return PrometheusQueryResult{}, errors.New("PromQL query must not be empty")
	}
	u := strings.TrimRight(baseURL, "/") + "/api/v1/query?query=" + url.QueryEscape(query)
	return executePromQuery(ctx, client, u)
}

// QueryPrometheusRange executes a range PromQL query against /api/v1/query_range.
func QueryPrometheusRange(ctx context.Context, client *http.Client, baseURL, query, start, end, step string) (PrometheusQueryResult, error) {
	if strings.TrimSpace(query) == "" {
		return PrometheusQueryResult{}, errors.New("PromQL query must not be empty")
	}
	params := url.Values{}
	params.Set("query", query)
	if start != "" {
		params.Set("start", start)
	}
	if end != "" {
		params.Set("end", end)
	}
	if step != "" {
		params.Set("step", step)
	}
	u := strings.TrimRight(baseURL, "/") + "/api/v1/query_range?" + params.Encode()
	return executePromQuery(ctx, client, u)
}

func executePromQuery(ctx context.Context, client *http.Client, endpoint string) (PrometheusQueryResult, error) {
	if client == nil {
		client = &http.Client{Timeout: 5 * time.Second}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return PrometheusQueryResult{}, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return PrometheusQueryResult{}, fmt.Errorf("prometheus query failed: %w", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, MaxResponseBytes))
	if err != nil {
		return PrometheusQueryResult{}, fmt.Errorf("read prometheus query response: %w", err)
	}
	var res PrometheusQueryResult
	if err := json.Unmarshal(body, &res); err != nil {
		return PrometheusQueryResult{}, fmt.Errorf("decode prometheus query JSON: %w", err)
	}
	if resp.StatusCode != http.StatusOK || res.Status != "success" {
		if res.Error != "" {
			return res, fmt.Errorf("prometheus query error (%d): %s", resp.StatusCode, res.Error)
		}
		return res, fmt.Errorf("prometheus query failed with HTTP %d (status=%q)", resp.StatusCode, res.Status)
	}
	return res, nil
}

var (
	secretBearerRe = regexp.MustCompile(`(?i)(authorization:\s*bearer\s+)\S+`)
	secretKVRe     = regexp.MustCompile(`(?i)((?:password|passwd|secret|token|api[_-]?key)\s*[=:]\s*)\S+`)
	validUnitRe    = regexp.MustCompile(`^[a-zA-Z0-9_.@-]+$`)
)

func redactLogLine(line string) string {
	line = secretBearerRe.ReplaceAllString(line, "${1}[REDACTED]")
	line = secretKVRe.ReplaceAllString(line, "${1}[REDACTED]")
	return line
}

// ReadServiceLogs returns bounded, secret-redacted journald log lines for an allowed systemd unit.
func ReadServiceLogs(ctx context.Context, service string, lines int, deps DiagnosticsDeps) LogQueryResult {
	res := LogQueryResult{Service: service}
	if !validUnitRe.MatchString(service) {
		res.Error = fmt.Sprintf("invalid systemd unit name %q", service)
		return res
	}
	if lines <= 0 {
		lines = DefaultLogLines
	}
	truncated := false
	if lines > MaxLogLines {
		lines = MaxLogLines
		truncated = true
	}
	if deps.ReadJournal == nil {
		deps.ReadJournal = runJournalctl
	}
	raw, err := deps.ReadJournal(ctx, service, lines)
	if err != nil {
		res.Error = redactLogLine(err.Error())
		return res
	}
	res.Available = true
	res.Truncated = truncated
	for _, line := range strings.Split(raw, "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		res.Lines = append(res.Lines, redactLogLine(line))
	}
	return res
}

// BuildDiagnosticsSnapshot combines host summary, component service/endpoint health,
// and Prometheus scrape target diagnostics into a single structured snapshot.
func BuildDiagnosticsSnapshot(ctx context.Context, info *detector.SystemInfo, prometheusBaseURL string, components []loader.ComponentPlan, deps DiagnosticsDeps) CollectionDiagnostics {
	if deps.HTTPClient == nil {
		deps.HTTPClient = defaultDeps().HTTPClient
	}
	if deps.IsServiceActive == nil {
		deps.IsServiceActive = defaultDeps().IsServiceActive
	}
	if deps.Now == nil {
		deps.Now = time.Now
	}

	out := CollectionDiagnostics{
		Timestamp: deps.Now().UTC(),
		Host:      SummarizeHost(info),
	}

	targets, tErr := CollectPrometheusTargets(ctx, deps.HTTPClient, prometheusBaseURL)
	if tErr != nil {
		out.Errors = append(out.Errors, "prometheus targets: "+tErr.Error())
	}
	out.Targets = targets

	// Index active target health by job name.
	jobHealth := make(map[string]TargetDiagnostic, len(targets.ActiveTargets))
	for _, t := range targets.ActiveTargets {
		if t.Job != "" {
			jobHealth[t.Job] = t
		}
	}

	for _, c := range components {
		ch := ComponentHealth{
			Name:         c.Name,
			ServiceName:  c.ServiceName,
			Endpoint:     c.ListenAddr,
			ScrapeHealth: "unknown",
		}
		if c.ServiceName != "" {
			ch.ServiceActive = deps.IsServiceActive(c.ServiceName)
		}
		if strings.HasPrefix(c.HealthURL, "http://") || strings.HasPrefix(c.HealthURL, "https://") {
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.HealthURL, nil)
			if err == nil {
				resp, doErr := deps.HTTPClient.Do(req)
				if doErr == nil {
					ch.EndpointUp = resp.StatusCode >= 200 && resp.StatusCode < 300
					_ = resp.Body.Close()
				} else {
					ch.Error = doErr.Error()
				}
			}
		}

		// Map component name to Prometheus job name; keep service health distinct from scrape health.
		jobName := componentJobName(c.Name)
		if jobName != "" {
			if td, ok := jobHealth[jobName]; ok {
				ch.ScrapeHealth = td.Health
				if td.LastError != "" && ch.Error == "" {
					ch.Error = td.LastError
				}
			} else if tErr == nil {
				ch.ScrapeHealth = "not_discovered"
			}
		}
		out.Components = append(out.Components, ch)
	}
	return out
}

func componentJobName(name string) string {
	switch name {
	case loader.Versions.Prometheus.Name:
		return "prometheus"
	case loader.Versions.NodeExporter.Name:
		return "node_exporter"
	case loader.Versions.Cadvisor.Name:
		return "cadvisor"
	case loader.Versions.ProcessExporter.Name:
		return "process_exporter"
	default:
		return ""
	}
}
