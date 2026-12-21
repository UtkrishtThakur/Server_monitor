package loader

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// PortConfig holds optional explicit port overrides and auto-allocation behavior.
// A zero port means "use the pinned default from Versions".
type PortConfig struct {
	NodeExporterPort    int
	PrometheusPort      int
	CadvisorPort        int
	ProcessExporterPort int
	PortViewerPort      int
	AutoAllocate        bool
	BindHost            string
	MaxSearchOffset     int
}

// AllocatedPort records the final port decision for a single component.
type AllocatedPort struct {
	Component      string
	ServiceName    string
	RequestedPort  int
	AllocatedPort  int
	BindHost       string
	Address        string
	Occupied       bool
	ManagedService bool
	Alternative    bool
	Owner          string
	Reason         string
}

// PortPlan summarizes all allocated ports for an installation plan.
type PortPlan struct {
	NodeExporter    AllocatedPort
	Prometheus      AllocatedPort
	Cadvisor        AllocatedPort
	ProcessExporter AllocatedPort
	PortViewer      AllocatedPort
	Entries         []AllocatedPort
	Conflicts       []string
	Warnings        []string
}

// PortProbe abstracts TCP listener checks and owner inspection for testability.
type PortProbe struct {
	ProcNetTCPPaths []string
	CheckListening  func(host string, port int) bool
	IsServiceActive func(unit string) bool
	IdentifyOwner   func(port int) string
}

func defaultPortProbe() PortProbe {
	return PortProbe{
		ProcNetTCPPaths: []string{"/proc/net/tcp", "/proc/net/tcp6"},
		CheckListening:  isTCPPortOccupied,
		IsServiceActive: checkSystemdServiceActive,
		IdentifyOwner:   identifyPortOwner,
	}
}

// DefaultPortConfig returns standard localhost-bound defaults with explicit conflict reporting.
func DefaultPortConfig() PortConfig {
	return PortConfig{
		BindHost:        "127.0.0.1",
		MaxSearchOffset: 50,
	}
}

func (c PortConfig) bindHost() string {
	if strings.TrimSpace(c.BindHost) == "" {
		return "127.0.0.1"
	}
	return strings.TrimSpace(c.BindHost)
}

func (c PortConfig) maxOffset() int {
	if c.MaxSearchOffset <= 0 {
		return 50
	}
	return c.MaxSearchOffset
}

func validatePortRange(name string, port int) error {
	if port < 1 || port > 65535 {
		return fmt.Errorf("invalid port %d for %s (must be 1-65535)", port, name)
	}
	return nil
}

func isTCPPortOccupied(host string, port int) bool {
	if isPortListeningInProc([]string{"/proc/net/tcp", "/proc/net/tcp6"}, port) {
		return true
	}
	targets := []string{
		net.JoinHostPort(host, strconv.Itoa(port)),
		net.JoinHostPort("127.0.0.1", strconv.Itoa(port)),
		net.JoinHostPort("::1", strconv.Itoa(port)),
	}
	seen := make(map[string]bool, len(targets))
	for _, addr := range targets {
		if seen[addr] {
			continue
		}
		seen[addr] = true
		conn, err := net.DialTimeout("tcp", addr, 150*time.Millisecond)
		if err == nil {
			_ = conn.Close()
			return true
		}
	}
	return false
}

// identifyPortOwner attempts best-effort read-only identification of the process or
// Docker container bound to the given TCP port. Returns "unknown" if unavailable.
func identifyPortOwner(port int) string {
	inodes := findListeningSocketInodes([]string{"/proc/net/tcp", "/proc/net/tcp6"}, port)
	if len(inodes) > 0 {
		if procName := findProcessBySocketInodes(inodes); procName != "" {
			return procName
		}
	}
	if dockerOwner := findDockerContainerByPort(port); dockerOwner != "" {
		return dockerOwner
	}
	return "unknown"
}

func findListeningSocketInodes(paths []string, targetPort int) map[string]bool {
	targetHex := fmt.Sprintf("%04X", targetPort)
	inodes := make(map[string]bool)
	for _, p := range paths {
		f, err := os.Open(p)
		if err != nil {
			continue
		}
		scanner := bufio.NewScanner(f)
		first := true
		for scanner.Scan() {
			if first {
				first = false
				continue
			}
			fields := strings.Fields(scanner.Text())
			if len(fields) < 10 {
				continue
			}
			if fields[3] != "0A" { // TCP_LISTEN
				continue
			}
			parts := strings.Split(fields[1], ":")
			if len(parts) == 2 && strings.EqualFold(parts[1], targetHex) && fields[9] != "0" {
				inodes[fields[9]] = true
			}
		}
		_ = f.Close()
	}
	return inodes
}

func findProcessBySocketInodes(inodes map[string]bool) string {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return ""
	}
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		pid := entry.Name()
		if _, err := strconv.Atoi(pid); err != nil {
			continue
		}
		fdDir := filepath.Join("/proc", pid, "fd")
		fds, err := os.ReadDir(fdDir)
		if err != nil {
			continue
		}
		for _, fd := range fds {
			link, err := os.Readlink(filepath.Join(fdDir, fd.Name()))
			if err != nil {
				continue
			}
			if strings.HasPrefix(link, "socket:[") && strings.HasSuffix(link, "]") {
				ino := strings.TrimSuffix(strings.TrimPrefix(link, "socket:["), "]")
				if inodes[ino] {
					comm, readErr := os.ReadFile(filepath.Join("/proc", pid, "comm"))
					if readErr == nil && strings.TrimSpace(string(comm)) != "" {
						return fmt.Sprintf("pid %s (%s)", pid, strings.TrimSpace(string(comm)))
					}
					return "pid " + pid
				}
			}
		}
	}
	return ""
}

func findDockerContainerByPort(port int) string {
	dockerBin, err := exec.LookPath("docker")
	if err != nil {
		return ""
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, dockerBin, "ps", "--format", "{{.Names}}\t{{.Ports}}").Output()
	if err != nil {
		return ""
	}
	needle := fmt.Sprintf(":%d->", port)
	for _, line := range strings.Split(string(out), "\n") {
		fields := strings.SplitN(line, "\t", 2)
		if len(fields) == 2 && strings.Contains(fields[1], needle) {
			return "docker container " + strings.TrimSpace(fields[0])
		}
	}
	return ""
}

// AllocatePorts centrally resolves and validates TCP ports for all selected components.
func AllocatePorts(req PlanRequest, cfg PortConfig) (PortPlan, error) {
	return AllocatePortsWithProbe(req, cfg, defaultPortProbe())
}

// AllocatePortsWithProbe resolves ports using the provided probe implementation.
func AllocatePortsWithProbe(req PlanRequest, cfg PortConfig, probe PortProbe) (PortPlan, error) {
	host := cfg.bindHost()
	maxOff := cfg.maxOffset()
	reserved := make(map[int]string)
	plan := PortPlan{}

	checkOne := func(rel ComponentRelease, override int) (AllocatedPort, error) {
		requested := rel.Port
		if override != 0 {
			requested = override
		}
		if err := validatePortRange(rel.Name, requested); err != nil {
			return AllocatedPort{}, err
		}

		ap := AllocatedPort{
			Component:     rel.Name,
			ServiceName:   rel.ServiceName,
			RequestedPort: requested,
			AllocatedPort: requested,
			BindHost:      host,
			Address:       net.JoinHostPort(host, strconv.Itoa(requested)),
		}

		inUseByPlan := reserved[requested] != ""
		occupied := false
		if !inUseByPlan && probe.CheckListening != nil {
			occupied = probe.CheckListening(host, requested)
		}
		if !inUseByPlan && !occupied && len(probe.ProcNetTCPPaths) > 0 {
			occupied = isPortListeningInProc(probe.ProcNetTCPPaths, requested)
		}

		unitName := rel.ServiceName + ".service"
		if occupied && probe.IsServiceActive != nil && probe.IsServiceActive(unitName) {
			ap.Occupied = true
			ap.ManagedService = true
			ap.Owner = unitName
			ap.Reason = fmt.Sprintf("occupied by existing managed service %s (safe idempotent update)", unitName)
			plan.Warnings = append(plan.Warnings, fmt.Sprintf("Port %d (%s) is in use by existing managed service %s", requested, ap.Address, unitName))
			reserved[requested] = rel.Name
			return ap, nil
		}

		if inUseByPlan || occupied {
			ap.Occupied = true
			if inUseByPlan {
				ap.Owner = "planned component " + reserved[requested]
			} else if probe.IdentifyOwner != nil {
				ap.Owner = probe.IdentifyOwner(requested)
			} else {
				ap.Owner = "unknown"
			}

			if !cfg.AutoAllocate {
				ap.Reason = fmt.Sprintf("CONFLICT: occupied by %s on %s", ap.Owner, ap.Address)
				plan.Conflicts = append(plan.Conflicts,
					fmt.Sprintf("port %d (%s) required for %s is already occupied by %s (pass --auto-allocate-ports or a custom port flag)", requested, ap.Address, rel.Name, ap.Owner))
				return ap, nil
			}

			found := false
			for off := 1; off <= maxOff; off++ {
				cand := requested + off
				if cand > 65535 {
					break
				}
				if reserved[cand] != "" {
					continue
				}
				candBusy := probe.CheckListening != nil && probe.CheckListening(host, cand)
				if !candBusy && len(probe.ProcNetTCPPaths) > 0 {
					candBusy = isPortListeningInProc(probe.ProcNetTCPPaths, cand)
				}
				if !candBusy {
					ap.AllocatedPort = cand
					ap.Address = net.JoinHostPort(host, strconv.Itoa(cand))
					ap.Alternative = true
					ap.Reason = fmt.Sprintf("default/requested port %d occupied by %s; allocated alternative %d", requested, ap.Owner, cand)
					plan.Warnings = append(plan.Warnings, ap.Reason)
					reserved[cand] = rel.Name
					found = true
					break
				}
			}
			if !found {
				ap.Reason = fmt.Sprintf("CONFLICT: port %d occupied by %s and no free alternative found within +%d", requested, ap.Owner, maxOff)
				plan.Conflicts = append(plan.Conflicts, ap.Reason)
			}
			return ap, nil
		}

		ap.Reason = "available"
		reserved[requested] = rel.Name
		return ap, nil
	}

	var err error
	if req.EnableNodeExporter {
		plan.NodeExporter, err = checkOne(Versions.NodeExporter, cfg.NodeExporterPort)
		if err != nil {
			return PortPlan{}, err
		}
		plan.Entries = append(plan.Entries, plan.NodeExporter)
	}
	if req.EnableCadvisor {
		plan.Cadvisor, err = checkOne(Versions.Cadvisor, cfg.CadvisorPort)
		if err != nil {
			return PortPlan{}, err
		}
		plan.Entries = append(plan.Entries, plan.Cadvisor)
	}
	if req.EnableProcessExporter {
		plan.ProcessExporter, err = checkOne(Versions.ProcessExporter, cfg.ProcessExporterPort)
		if err != nil {
			return PortPlan{}, err
		}
		plan.Entries = append(plan.Entries, plan.ProcessExporter)
	}
	if req.EnablePortViewer {
		plan.PortViewer, err = checkOne(Versions.PortViewer, cfg.PortViewerPort)
		if err != nil {
			return PortPlan{}, err
		}
		plan.Entries = append(plan.Entries, plan.PortViewer)
	}
	if req.EnablePrometheus {
		plan.Prometheus, err = checkOne(Versions.Prometheus, cfg.PrometheusPort)
		if err != nil {
			return PortPlan{}, err
		}
		plan.Entries = append(plan.Entries, plan.Prometheus)
	}

	return plan, nil
}

// RevalidatePortBeforeStart performs a late check immediately before service startup to
// detect TOCTOU conflicts without disturbing any existing process.
func RevalidatePortBeforeStart(ap AllocatedPort, probe PortProbe) error {
	if ap.ManagedService {
		return nil
	}
	occupied := probe.CheckListening != nil && probe.CheckListening(ap.BindHost, ap.AllocatedPort)
	if !occupied && len(probe.ProcNetTCPPaths) > 0 {
		occupied = isPortListeningInProc(probe.ProcNetTCPPaths, ap.AllocatedPort)
	}
	if occupied {
		owner := "unknown"
		if probe.IdentifyOwner != nil {
			owner = probe.IdentifyOwner(ap.AllocatedPort)
		}
		return fmt.Errorf("port %s for %s became occupied before startup by %s (TOCTOU conflict; refusing to disturb existing process)", ap.Address, ap.Component, owner)
	}
	return nil
}

// ValidateUniquePort checks that a port is non-empty and valid when building scrape targets.
func (p PortPlan) BuildScrapeTargets(req PlanRequest) []ScrapeTarget {
	var targets []ScrapeTarget
	if req.EnablePrometheus {
		addr := p.Prometheus.Address
		if addr == "" {
			addr = Versions.Prometheus.ListenAddr
		}
		targets = append(targets, ScrapeTarget{
			JobName:  "prometheus",
			Exporter: "prometheus",
			Targets:  []string{addr},
		})
	}
	if req.EnableNodeExporter {
		addr := p.NodeExporter.Address
		if addr == "" {
			addr = Versions.NodeExporter.ListenAddr
		}
		targets = append(targets, ScrapeTarget{
			JobName:  "node_exporter",
			Exporter: "node_exporter",
			Targets:  []string{addr},
		})
	}
	if req.EnableCadvisor {
		addr := p.Cadvisor.Address
		if addr == "" {
			addr = Versions.Cadvisor.ListenAddr
		}
		targets = append(targets, ScrapeTarget{
			JobName:  "cadvisor",
			Exporter: "cadvisor",
			Targets:  []string{addr},
		})
	}
	if req.EnableProcessExporter {
		addr := p.ProcessExporter.Address
		if addr == "" {
			addr = Versions.ProcessExporter.ListenAddr
		}
		targets = append(targets, ScrapeTarget{
			JobName:  "process_exporter",
			Exporter: "process_exporter",
			Targets:  []string{addr},
		})
	}
	if req.EnablePortViewer {
		addr := p.PortViewer.Address
		if addr == "" {
			addr = Versions.PortViewer.ListenAddr
		}
		targets = append(targets, ScrapeTarget{
			JobName:  "port-viewer",
			Exporter: "port_viewer",
			Targets:  []string{addr},
		})
	}
	return targets
}

// ErrPortConflict is returned when a required port cannot be safely allocated.
var ErrPortConflict = errors.New("port conflict")
