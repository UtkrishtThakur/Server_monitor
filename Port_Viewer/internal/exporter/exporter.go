// Package exporter maintains a concurrency-safe snapshot of discovered ports
// and exposes them as Prometheus metrics via an HTTP handler.
package exporter

import (
	"context"
	"log"
	"net/http"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"

	"server-monitoring/port-viewer/internal/process"
)

const (
	// MetricPortInfo exposes one gauge sample (value 1) per occupied port and owning process.
	MetricPortInfo = "server_monitoring_port_info"
	// MetricScanSuccess reports 1 if the most recent scan succeeded, otherwise 0.
	MetricScanSuccess = "server_monitoring_port_viewer_scan_success"
	// MetricScanDurationSeconds reports the duration of the most recent scan attempt.
	MetricScanDurationSeconds = "server_monitoring_port_viewer_scan_duration_seconds"
	// MetricLastScanTimestampSeconds reports the Unix timestamp of the most recent successful scan.
	MetricLastScanTimestampSeconds = "server_monitoring_port_viewer_last_scan_timestamp_seconds"
	// MetricUnattributedSockets reports how many discovered sockets fell back to unknown process ownership.
	MetricUnattributedSockets = "server_monitoring_port_viewer_unattributed_sockets"
)

var (
	portInfoDesc = prometheus.NewDesc(
		MetricPortInfo,
		"Occupied TCP listening or UDP bound port attributed to a host process.",
		[]string{"protocol", "address", "port", "state", "pid", "process_name", "user", "executable"},
		nil,
	)
	scanSuccessDesc = prometheus.NewDesc(
		MetricScanSuccess,
		"Whether the most recent port discovery scan succeeded (1) or failed (0).",
		nil,
		nil,
	)
	scanDurationDesc = prometheus.NewDesc(
		MetricScanDurationSeconds,
		"Duration in seconds of the most recent port discovery scan attempt.",
		nil,
		nil,
	)
	lastScanTimestampDesc = prometheus.NewDesc(
		MetricLastScanTimestampSeconds,
		"Unix timestamp in seconds of the most recent successful port discovery scan.",
		nil,
		nil,
	)
	unattributedSocketsDesc = prometheus.NewDesc(
		MetricUnattributedSockets,
		"Number of discovered sockets whose process owner could not be attributed and fell back to unknown.",
		nil,
		nil,
	)
)

// ScanFunc executes a single discovery and attribution scan.
type ScanFunc func(ctx context.Context) ([]process.AttributedSocket, error)

// Config configures the Exporter.
type Config struct {
	ScanInterval time.Duration
	ScanTimeout  time.Duration
	ScanFunc     ScanFunc
	Now          func() time.Time
	Logger       *log.Logger
}

type portSampleKey struct {
	protocol    string
	address     string
	port        string
	state       string
	pid         string
	processName string
	user        string
	executable  string
}

// Snapshot is an immutable view of the latest completed scan state.
type Snapshot struct {
	Entries             []portSampleKey
	UnattributedSockets int
	LastAttemptSuccess  bool
	LastDurationSec     float64
	LastSuccessUnixSec  float64
	HasSuccess          bool
}

// Exporter periodically executes ScanFunc, stores the latest snapshot safely,
// and implements prometheus.Collector for HTTP scrapes.
type Exporter struct {
	scanInterval time.Duration
	scanTimeout  time.Duration
	scanFunc     ScanFunc
	now          func() time.Time
	logger       *log.Logger

	scanning atomic.Bool

	mu              sync.RWMutex
	snapshot        *Snapshot
	prevScanSuccess bool
	hasLoggedState  bool
}

// New constructs a new Exporter with the provided configuration.
func New(cfg Config) *Exporter {
	interval := cfg.ScanInterval
	if interval <= 0 {
		interval = 2 * time.Second
	}
	timeout := cfg.ScanTimeout
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}

	return &Exporter{
		scanInterval: interval,
		scanTimeout:  timeout,
		scanFunc:     cfg.ScanFunc,
		now:          nowFn,
		logger:       cfg.Logger,
		snapshot:     &Snapshot{},
	}
}

// Run starts the background scanning loop. It performs one scan immediately
// and then scans on each interval tick until ctx is cancelled. Scans never overlap.
func (e *Exporter) Run(ctx context.Context) {
	e.RunOnce(ctx)

	ticker := time.NewTicker(e.scanInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			e.RunOnce(ctx)
		}
	}
}

// RunOnce executes a single scan if no scan is already running.
// Returns true if a scan was executed, or false if skipped due to an in-flight scan.
func (e *Exporter) RunOnce(ctx context.Context) bool {
	if e.scanFunc == nil {
		return false
	}
	if !e.scanning.CompareAndSwap(false, true) {
		return false
	}
	defer e.scanning.Store(false)

	scanCtx, cancel := context.WithTimeout(ctx, e.scanTimeout)
	defer cancel()

	start := e.now()
	entries, err := e.scanFunc(scanCtx)
	finished := e.now()
	duration := finished.Sub(start).Seconds()
	if duration < 0 {
		duration = 0
	}

	e.mu.Lock()
	defer e.mu.Unlock()

	if err != nil {
		// Preserve the last successful snapshot's entries and LastSuccessUnixSec
		// so Prometheus can distinguish stale data from a fresh successful scan.
		next := &Snapshot{
			Entries:             e.snapshot.Entries,
			UnattributedSockets: e.snapshot.UnattributedSockets,
			LastAttemptSuccess:  false,
			LastDurationSec:     duration,
			LastSuccessUnixSec:  e.snapshot.LastSuccessUnixSec,
			HasSuccess:          e.snapshot.HasSuccess,
		}
		e.snapshot = next
		e.logTransition(false, err)
		return true
	}

	deduped := deduplicateEntries(entries)
	unattributed := process.CountUnattributed(entries)
	next := &Snapshot{
		Entries:             deduped,
		UnattributedSockets: unattributed,
		LastAttemptSuccess:  true,
		LastDurationSec:     duration,
		LastSuccessUnixSec:  float64(finished.UnixNano()) / 1e9,
		HasSuccess:          true,
	}
	e.snapshot = next
	e.logTransition(true, nil)
	return true
}

func (e *Exporter) logTransition(success bool, err error) {
	if e.logger == nil {
		return
	}
	if !e.hasLoggedState || e.prevScanSuccess != success {
		if success {
			if e.hasLoggedState {
				e.logger.Printf("scan recovered: discovered %d port entries", len(e.snapshot.Entries))
			}
		} else {
			e.logger.Printf("scan failed: %v", err)
		}
		e.prevScanSuccess = success
		e.hasLoggedState = true
	}
}

// Snapshot returns a copy reference to the current immutable snapshot.
func (e *Exporter) Snapshot() Snapshot {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return *e.snapshot
}

// Describe implements prometheus.Collector.
func (e *Exporter) Describe(ch chan<- *prometheus.Desc) {
	ch <- portInfoDesc
	ch <- scanSuccessDesc
	ch <- scanDurationDesc
	ch <- lastScanTimestampDesc
	ch <- unattributedSocketsDesc
}

// Collect implements prometheus.Collector without triggering any /proc scan.
func (e *Exporter) Collect(ch chan<- prometheus.Metric) {
	e.mu.RLock()
	snap := e.snapshot
	e.mu.RUnlock()

	successVal := 0.0
	if snap.LastAttemptSuccess {
		successVal = 1.0
	}

	ch <- prometheus.MustNewConstMetric(scanSuccessDesc, prometheus.GaugeValue, successVal)
	ch <- prometheus.MustNewConstMetric(scanDurationDesc, prometheus.GaugeValue, snap.LastDurationSec)
	ch <- prometheus.MustNewConstMetric(lastScanTimestampDesc, prometheus.GaugeValue, snap.LastSuccessUnixSec)
	ch <- prometheus.MustNewConstMetric(unattributedSocketsDesc, prometheus.GaugeValue, float64(snap.UnattributedSockets))

	for _, item := range snap.Entries {
		ch <- prometheus.MustNewConstMetric(
			portInfoDesc,
			prometheus.GaugeValue,
			1,
			item.protocol,
			item.address,
			item.port,
			item.state,
			item.pid,
			item.processName,
			item.user,
			item.executable,
		)
	}
}

// Handler returns an HTTP handler serving /metrics and /healthz using an
// isolated Prometheus registry.
func (e *Exporter) Handler() http.Handler {
	reg := prometheus.NewRegistry()
	reg.MustRegister(e)

	mux := http.NewServeMux()
	mux.Handle("/metrics", promhttp.HandlerFor(reg, promhttp.HandlerOpts{
		ErrorHandling: promhttp.HTTPErrorOnError,
		Timeout:       10 * time.Second,
	}))
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		if r.Method == http.MethodGet {
			_, _ = w.Write([]byte("ok\n"))
		}
	})
	return mux
}

// NewServer constructs an HTTP server with safe timeouts for the exporter.
func NewServer(addr string, handler http.Handler) *http.Server {
	return &http.Server{
		Addr:              addr,
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
}

// deduplicateEntries removes duplicate label tuples (e.g. from SO_REUSEPORT
// sockets owned by the same process) so Prometheus never rejects a scrape.
func deduplicateEntries(entries []process.AttributedSocket) []portSampleKey {
	if len(entries) == 0 {
		return nil
	}
	seen := make(map[portSampleKey]struct{}, len(entries))
	out := make([]portSampleKey, 0, len(entries))
	for _, entry := range entries {
		key := portSampleKey{
			protocol:    entry.Socket.Protocol,
			address:     entry.Socket.Address,
			port:        strconv.Itoa(int(entry.Socket.Port)),
			state:       entry.Socket.State,
			pid:         entry.Owner.PID,
			processName: entry.Owner.ProcessName,
			user:        entry.Owner.User,
			executable:  entry.Owner.Executable,
		}
		if _, dup := seen[key]; dup {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, key)
	}
	return out
}
