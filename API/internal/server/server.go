// Package server implements the HTTP control plane API with session authentication,
// Prometheus-backed status/ports/preset-metric endpoints, and allowlisted journald SSE logs.
package server

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"sort"
	"strconv"
	"strings"
	"time"

	"server-monitoring/api/internal/auth"
	"server-monitoring/api/internal/prom"
)

// PresetQueries defines the strict allowlist of PromQL expressions exposed via
// GET /api/v1/metrics/query?q=<preset>.
var PresetQueries = map[string]string{
	"cpu":       `100 - (avg by (instance) (rate(node_cpu_seconds_total{mode="idle"}[5m])) * 100)`,
	"memory":    `(1 - (node_memory_MemAvailable_bytes / node_memory_MemTotal_bytes)) * 100`,
	"disk":      `avg by (mountpoint) ((1 - (node_filesystem_avail_bytes{fstype=~"ext4|xfs|btrfs|f2fs|zfs",mountpoint!~"/boot.*|/var/lib/docker.*|/snap.*"} / node_filesystem_size_bytes{fstype=~"ext4|xfs|btrfs|f2fs|zfs",mountpoint!~"/boot.*|/var/lib/docker.*|/snap.*"})) * 100)`,
	"network":   `sum by (device) (rate(node_network_receive_bytes_total[5m]) + rate(node_network_transmit_bytes_total[5m]))`,
	"processes": `sum by (groupname) (namedprocess_namegroup_num_procs)`,
}

// RangeWindowSpec maps a supported query window name to its duration and Prometheus step.
type RangeWindowSpec struct {
	Duration time.Duration
	Step     time.Duration
}

// AllowedRangeWindows defines the supported windows for GET /api/v1/metrics/range.
var AllowedRangeWindows = map[string]RangeWindowSpec{
	"5m":  {Duration: 5 * time.Minute, Step: 5 * time.Second},
	"15m": {Duration: 15 * time.Minute, Step: 5 * time.Second},
	"1h":  {Duration: time.Hour, Step: 15 * time.Second},
	"6h":  {Duration: 6 * time.Hour, Step: 60 * time.Second},
}

// AllowedLogUnits defines the strict allowlist of systemd units for SSE log streaming.
var AllowedLogUnits = map[string]string{
	"node-exporter":    "server-monitoring-node-exporter.service",
	"cadvisor":         "server-monitoring-cadvisor.service",
	"docker-proxy":     "server-monitoring-docker-proxy.service",
	"process-exporter": "server-monitoring-process-exporter.service",
	"port-viewer":      "server-monitoring-port-viewer.service",
	"prometheus":       "server-monitoring-prometheus.service",
	"api":              "server-monitoring-api.service",
}

// PortEntry represents a single active listening/bound socket returned by /api/v1/ports.
type PortEntry struct {
	Protocol    string `json:"protocol"`
	Address     string `json:"address"`
	Port        int    `json:"port"`
	State       string `json:"state"`
	PID         string `json:"pid"`
	ProcessName string `json:"process_name"`
	User        string `json:"user"`
	Executable  string `json:"executable"`
}

// ContainerEntry represents a single container summarized from cAdvisor metrics in Prometheus.
type ContainerEntry struct {
	Name        string  `json:"name"`
	ID          string  `json:"id"`
	ShortID     string  `json:"shortId,omitempty"`
	Image       string  `json:"image"`
	Project     string  `json:"project,omitempty"`
	State       string  `json:"state,omitempty"`
	CPUPercent  float64 `json:"cpu_percent"`
	MemoryBytes float64 `json:"memory_bytes"`
	RxBytes     float64 `json:"rx_bytes"`
	TxBytes     float64 `json:"tx_bytes"`
	LastSeen    float64 `json:"last_seen"`
}

type dockerMeta struct {
	ShortID string
	Name    string
	Image   string
	Project string
	State   string
}

// Server serves the Server Monitoring control plane HTTP API.
type Server struct {
	auth           *auth.Manager
	prom           *prom.Client
	fsMapperURL    string
	fsClient       *http.Client
	dockerProxyURL string
	dockerClient   *http.Client
	mux            *http.ServeMux
}

// New constructs a Server with all public and protected routes registered.
func New(authMgr *auth.Manager, promClient *prom.Client, fsMapperURL ...string) *Server {
	mapper := "http://fs-mapper:9258"
	if len(fsMapperURL) > 0 && strings.TrimSpace(fsMapperURL[0]) != "" {
		mapper = strings.TrimRight(strings.TrimSpace(fsMapperURL[0]), "/")
	}
	dockerProxy := strings.TrimRight(strings.TrimSpace(os.Getenv("DOCKER_PROXY_URL")), "/")
	if dockerProxy == "" {
		dockerProxy = "http://docker-proxy:2375"
	}
	s := &Server{
		auth:           authMgr,
		prom:           promClient,
		fsMapperURL:    mapper,
		fsClient:       &http.Client{Timeout: 10 * time.Second},
		dockerProxyURL: dockerProxy,
		dockerClient:   &http.Client{Timeout: 2 * time.Second},
		mux:            http.NewServeMux(),
	}
	s.routes()
	return s
}

// Handler returns the root HTTP handler wrapped with security headers.
func (s *Server) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		s.mux.ServeHTTP(w, r)
	})
}

// NewHTTPServer builds an *http.Server with safe header/read/idle timeouts.
// WriteTimeout is intentionally 0 so long-lived SSE log streams remain open.
func NewHTTPServer(addr string, handler http.Handler) *http.Server {
	return &http.Server{
		Addr:              addr,
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
}

func (s *Server) routes() {
	// Public routes
	s.mux.HandleFunc("GET /api/v1/health", s.handleHealth)
	s.mux.HandleFunc("POST /api/v1/auth/login", s.handleLogin)
	s.mux.HandleFunc("POST /api/v1/auth/logout", s.handleLogout)

	// Protected routes
	s.mux.Handle("GET /api/v1/status", s.requireAuth(http.HandlerFunc(s.handleStatus)))
	s.mux.Handle("GET /api/v1/ports", s.requireAuth(http.HandlerFunc(s.handlePorts)))
	s.mux.Handle("GET /api/v1/containers", s.requireAuth(http.HandlerFunc(s.handleContainers)))
	s.mux.Handle("GET /api/v1/metrics/query", s.requireAuth(http.HandlerFunc(s.handleMetricsQuery)))
	s.mux.Handle("GET /api/v1/metrics/range", s.requireAuth(http.HandlerFunc(s.handleMetricsRange)))
	s.mux.Handle("GET /api/v1/logs/stream", s.requireAuth(http.HandlerFunc(s.handleLogsStream)))
	s.mux.Handle("GET /api/v1/fs/summary", s.requireAuth(http.HandlerFunc(s.handleFSSummary)))
	s.mux.Handle("GET /api/v1/fs/tree", s.requireAuth(http.HandlerFunc(s.handleFSTree)))
	s.mux.Handle("GET /api/v1/fs/children", s.requireAuth(http.HandlerFunc(s.handleFSChildren)))
	s.mux.Handle("POST /api/v1/fs/rescan", s.requireAuth(http.HandlerFunc(s.handleFSRescan)))

	// Embedded React SPA (Web/dist copied into internal/server/dist at Docker build time)
	s.mux.Handle("/", uiHandler())
}

func (s *Server) requireAuth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !s.auth.ValidateRequest(r) {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) handleHealth(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{
		"status":  "ok",
		"service": "server-monitoring-api",
	})
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Password string `json:"password"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request body"})
		return
	}
	ok, err := s.auth.CheckPassword(body.Password)
	if err != nil || !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid credentials"})
		return
	}
	s.auth.IssueCookie(w)
	writeJSON(w, http.StatusOK, map[string]bool{"authenticated": true})
}

func (s *Server) handleLogout(w http.ResponseWriter, _ *http.Request) {
	s.auth.ClearCookie(w)
	writeJSON(w, http.StatusOK, map[string]bool{"authenticated": false})
}

func (s *Server) handleStatus(w http.ResponseWriter, r *http.Request) {
	targets, err := s.prom.Targets(r.Context())
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"targets": targets})
}

func (s *Server) handlePorts(w http.ResponseWriter, r *http.Request) {
	samples, err := s.prom.Query(r.Context(), "server_monitoring_port_info")
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
		return
	}
	ports := make([]PortEntry, 0, len(samples))
	for _, sample := range samples {
		portNum, _ := strconv.Atoi(sample.Labels["port"])
		ports = append(ports, PortEntry{
			Protocol:    sample.Labels["protocol"],
			Address:     sample.Labels["address"],
			Port:        portNum,
			State:       sample.Labels["state"],
			PID:         sample.Labels["pid"],
			ProcessName: sample.Labels["process_name"],
			User:        sample.Labels["user"],
			Executable:  sample.Labels["executable"],
		})
	}

	unattributed := 0
	if unattrSamples, uErr := s.prom.Query(r.Context(), "server_monitoring_port_viewer_unattributed_sockets"); uErr == nil && len(unattrSamples) > 0 {
		unattributed = int(unattrSamples[0].Value)
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"ports":                ports,
		"unattributed_sockets": unattributed,
	})
}

func (s *Server) fetchDockerMetadata(ctx context.Context) map[string]dockerMeta {
	result := make(map[string]dockerMeta)
	if s.dockerProxyURL == "" || s.dockerClient == nil {
		return result
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.dockerProxyURL+"/containers/json?all=1", nil)
	if err != nil {
		return result
	}
	resp, err := s.dockerClient.Do(req)
	if err != nil {
		return result
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return result
	}
	var raw []struct {
		ID     string            `json:"Id"`
		Names  []string          `json:"Names"`
		Image  string            `json:"Image"`
		State  string            `json:"State"`
		Labels map[string]string `json:"Labels"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4*1024*1024)).Decode(&raw); err != nil {
		return result
	}
	for _, c := range raw {
		shortID := c.ID
		if len(shortID) > 12 {
			shortID = shortID[:12]
		}
		name := shortID
		if len(c.Names) > 0 && strings.TrimSpace(c.Names[0]) != "" {
			name = strings.TrimPrefix(strings.TrimSpace(c.Names[0]), "/")
		}
		meta := dockerMeta{
			ShortID: shortID,
			Name:    name,
			Image:   c.Image,
			Project: c.Labels["com.docker.compose.project"],
			State:   c.State,
		}
		if shortID != "" {
			result[shortID] = meta
		}
		if c.ID != "" {
			result[c.ID] = meta
		}
	}
	return result
}

func (s *Server) handleContainers(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	useScopeFallback := false
	seenSamples, err := s.prom.Query(ctx, `container_last_seen{name!=""}`)
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{
			"cadvisor_up": false,
			"containers":  []ContainerEntry{},
		})
		return
	}
	if len(seenSamples) == 0 {
		useScopeFallback = true
		seenSamples, err = s.prom.Query(ctx, `container_last_seen{id=~"/system.slice/docker-.*\\.scope"}`)
		if err != nil || len(seenSamples) == 0 {
			writeJSON(w, http.StatusOK, map[string]any{
				"cadvisor_up": false,
				"containers":  []ContainerEntry{},
			})
			return
		}
	}

	shortIDFromScope := func(id string) string {
		id = strings.TrimSpace(id)
		if strings.HasPrefix(id, "/system.slice/docker-") && strings.HasSuffix(id, ".scope") {
			raw := strings.TrimSuffix(strings.TrimPrefix(id, "/system.slice/docker-"), ".scope")
			if len(raw) > 12 {
				return raw[:12]
			}
			return raw
		}
		return ""
	}

	keyFor := func(labels map[string]string) string {
		if !useScopeFallback {
			return strings.TrimSpace(labels["name"])
		}
		if sid := shortIDFromScope(labels["id"]); sid != "" {
			return "docker-" + sid
		}
		return ""
	}

	metaMap := s.fetchDockerMetadata(ctx)

	byName := make(map[string]*ContainerEntry, len(seenSamples))
	for _, sample := range seenSamples {
		key := keyFor(sample.Labels)
		if key == "" || key == "/" {
			continue
		}
		sid := shortIDFromScope(sample.Labels["id"])
		name := key
		image := sample.Labels["image"]
		project := ""
		state := ""
		if sid != "" {
			if m, ok := metaMap[sid]; ok {
				name = m.Name
				if m.Image != "" {
					image = m.Image
				}
				project = m.Project
				state = m.State
			}
		} else if len(sample.Labels["id"]) >= 12 {
			raw := strings.TrimPrefix(sample.Labels["id"], "/docker/")
			if len(raw) >= 12 {
				sid = raw[:12]
				if m, ok := metaMap[sid]; ok {
					if m.Image != "" && image == "" {
						image = m.Image
					}
					project = m.Project
					state = m.State
				}
			}
		}
		byName[key] = &ContainerEntry{
			Name:     name,
			ID:       sample.Labels["id"],
			ShortID:  sid,
			Image:    image,
			Project:  project,
			State:    state,
			LastSeen: sample.Value,
		}
	}

	cpuQuery := `rate(container_cpu_usage_seconds_total{name!=""}[1m]) * 100`
	memQuery := `container_memory_usage_bytes{name!=""}`
	rxQuery := `sum by (name) (container_network_receive_bytes_total{name!=""})`
	txQuery := `sum by (name) (container_network_transmit_bytes_total{name!=""})`
	if useScopeFallback {
		cpuQuery = `rate(container_cpu_usage_seconds_total{id=~"/system.slice/docker-.*\\.scope"}[1m]) * 100`
		memQuery = `container_memory_usage_bytes{id=~"/system.slice/docker-.*\\.scope"}`
		rxQuery = `sum by (id) (container_network_receive_bytes_total{id=~"/system.slice/docker-.*\\.scope"})`
		txQuery = `sum by (id) (container_network_transmit_bytes_total{id=~"/system.slice/docker-.*\\.scope"})`
	}

	if cpuSamples, cErr := s.prom.Query(ctx, cpuQuery); cErr == nil {
		for _, sample := range cpuSamples {
			if entry, ok := byName[keyFor(sample.Labels)]; ok {
				entry.CPUPercent += sample.Value
			}
		}
	}
	if memSamples, mErr := s.prom.Query(ctx, memQuery); mErr == nil {
		for _, sample := range memSamples {
			if entry, ok := byName[keyFor(sample.Labels)]; ok {
				entry.MemoryBytes = sample.Value
			}
		}
	}
	if rxSamples, rxErr := s.prom.Query(ctx, rxQuery); rxErr == nil {
		for _, sample := range rxSamples {
			if entry, ok := byName[keyFor(sample.Labels)]; ok {
				entry.RxBytes = sample.Value
			}
		}
	}
	if txSamples, txErr := s.prom.Query(ctx, txQuery); txErr == nil {
		for _, sample := range txSamples {
			if entry, ok := byName[keyFor(sample.Labels)]; ok {
				entry.TxBytes = sample.Value
			}
		}
	}

	containers := make([]ContainerEntry, 0, len(byName))
	for _, entry := range byName {
		containers = append(containers, *entry)
	}
	sort.Slice(containers, func(i, j int) bool {
		return containers[i].Name < containers[j].Name
	})

	writeJSON(w, http.StatusOK, map[string]any{
		"cadvisor_up": len(containers) > 0,
		"containers":  containers,
	})
}

func (s *Server) handleMetricsQuery(w http.ResponseWriter, r *http.Request) {
	preset := strings.TrimSpace(r.URL.Query().Get("q"))
	expr, ok := PresetQueries[preset]
	if !ok {
		writeJSON(w, http.StatusBadRequest, map[string]string{
			"error": "unknown or missing preset query; allowed: cpu, memory, disk, network, processes",
		})
		return
	}
	samples, err := s.prom.Query(r.Context(), expr)
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"preset":  preset,
		"results": samples,
	})
}

func (s *Server) handleMetricsRange(w http.ResponseWriter, r *http.Request) {
	preset := strings.TrimSpace(r.URL.Query().Get("q"))
	expr, ok := PresetQueries[preset]
	if !ok {
		writeJSON(w, http.StatusBadRequest, map[string]string{
			"error": "unknown or missing preset query; allowed: cpu, memory, disk, network, processes",
		})
		return
	}

	window := strings.TrimSpace(r.URL.Query().Get("window"))
	if window == "" {
		window = "15m"
	}
	spec, ok := AllowedRangeWindows[window]
	if !ok {
		writeJSON(w, http.StatusBadRequest, map[string]string{
			"error": "invalid window; allowed: 5m, 15m, 1h, 6h",
		})
		return
	}

	end := time.Now()
	start := end.Add(-spec.Duration)
	series, err := s.prom.QueryRange(r.Context(), expr, start, end, spec.Step)
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
		return
	}

	type cleanSeries struct {
		Label  string       `json:"label"`
		Points [][2]float64 `json:"points"`
	}
	out := make([]cleanSeries, 0, len(series))
	for _, s := range series {
		out = append(out, cleanSeries{
			Label:  s.Label,
			Points: s.Points,
		})
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"preset":       preset,
		"window":       window,
		"step_seconds": spec.Step.Seconds(),
		"series":       out,
	})
}

func (s *Server) handleLogsStream(w http.ResponseWriter, r *http.Request) {
	component := strings.TrimSpace(r.URL.Query().Get("component"))
	args := []string{"-f", "-n", "50", "--no-pager"}
	if component != "" && component != "all" {
		unit, ok := AllowedLogUnits[component]
		if !ok {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid component name"})
			return
		}
		args = append(args, "-u", unit)
	}

	flusher, ok := w.(http.Flusher)
	if !ok {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "streaming unsupported"})
		return
	}

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.WriteHeader(http.StatusOK)
	flusher.Flush()

	emitError := func(msg string) {
		clean := strings.ReplaceAll(strings.TrimSpace(msg), "\n", " ")
		if clean == "" {
			clean = "journalctl error"
		}
		_, _ = fmt.Fprintf(w, "event: error\ndata: %s\n\n", clean)
		flusher.Flush()
	}

	if _, err := exec.LookPath("journalctl"); err != nil {
		emitError("journalctl binary not found in API runtime")
		return
	}

	cmd := exec.CommandContext(r.Context(), "journalctl", args...)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		emitError("failed to open journalctl stdout pipe")
		return
	}
	stderr, err := cmd.StderrPipe()
	if err != nil {
		emitError("failed to open journalctl stderr pipe")
		return
	}
	if err := cmd.Start(); err != nil {
		emitError("failed to start journalctl: " + err.Error())
		return
	}

	errCh := make(chan string, 1)
	go func() {
		var buf strings.Builder
		sc := bufio.NewScanner(stderr)
		for sc.Scan() {
			if buf.Len() > 0 {
				buf.WriteByte(' ')
			}
			buf.WriteString(sc.Text())
		}
		errCh <- buf.String()
	}()

	scanner := bufio.NewScanner(stdout)
	for scanner.Scan() {
		select {
		case <-r.Context().Done():
			_ = cmd.Wait()
			return
		default:
			_, _ = fmt.Fprintf(w, "data: %s\n\n", scanner.Text())
			flusher.Flush()
		}
	}

	waitErr := cmd.Wait()
	stderrMsg := <-errCh
	if r.Context().Err() == nil && (waitErr != nil || stderrMsg != "") {
		if stderrMsg != "" {
			emitError(stderrMsg)
		} else {
			emitError("journalctl exited: " + waitErr.Error())
		}
	}
}

func (s *Server) proxyFS(w http.ResponseWriter, r *http.Request, method, endpoint string, q url.Values) {
	target := s.fsMapperURL + endpoint
	if len(q) > 0 {
		target += "?" + q.Encode()
	}
	req, err := http.NewRequestWithContext(r.Context(), method, target, nil)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to build fs-mapper request"})
		return
	}
	resp, err := s.fsClient.Do(req)
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": "fs-mapper unavailable"})
		return
	}
	defer resp.Body.Close()
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, io.LimitReader(resp.Body, 8*1024*1024))
}

func (s *Server) handleFSSummary(w http.ResponseWriter, r *http.Request) {
	s.proxyFS(w, r, http.MethodGet, "/api/fs/summary", nil)
}

func (s *Server) handleFSTree(w http.ResponseWriter, r *http.Request) {
	q := url.Values{}
	if p := r.URL.Query().Get("path"); p != "" {
		q.Set("path", p)
	}
	if d := r.URL.Query().Get("depth"); d != "" {
		q.Set("depth", d)
	}
	s.proxyFS(w, r, http.MethodGet, "/api/fs/tree", q)
}

func (s *Server) handleFSChildren(w http.ResponseWriter, r *http.Request) {
	q := url.Values{}
	if p := r.URL.Query().Get("path"); p != "" {
		q.Set("path", p)
	}
	s.proxyFS(w, r, http.MethodGet, "/api/fs/children", q)
}

func (s *Server) handleFSRescan(w http.ResponseWriter, r *http.Request) {
	s.proxyFS(w, r, http.MethodPost, "/api/fs/rescan", nil)
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}
