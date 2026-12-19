package loader

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func fullPortRequest() PlanRequest {
	return PlanRequest{
		EnableNodeExporter:    true,
		EnableCadvisor:        true,
		EnableProcessExporter: true,
		EnablePrometheus:      true,
	}
}

func TestAllocatePortsAllFree(t *testing.T) {
	probe := PortProbe{
		CheckListening:  func(string, int) bool { return false },
		IsServiceActive: func(string) bool { return false },
		IdentifyOwner:   func(int) string { return "unknown" },
	}
	plan, err := AllocatePortsWithProbe(fullPortRequest(), DefaultPortConfig(), probe)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(plan.Conflicts) != 0 {
		t.Fatalf("expected no conflicts, got %v", plan.Conflicts)
	}
	if plan.NodeExporter.AllocatedPort != 9100 || plan.Prometheus.AllocatedPort != 9090 || plan.Cadvisor.AllocatedPort != 8080 || plan.ProcessExporter.AllocatedPort != 9256 {
		t.Fatalf("unexpected default allocated ports: %+v", plan.Entries)
	}
}

func TestAllocatePortsEachOccupiedIndependently(t *testing.T) {
	for _, busy := range []int{9100, 9090, 8080, 9256} {
		probe := PortProbe{
			CheckListening:  func(_ string, port int) bool { return port == busy },
			IsServiceActive: func(string) bool { return false },
			IdentifyOwner:   func(int) string { return "pid 4321 (nginx)" },
		}
		plan, err := AllocatePortsWithProbe(fullPortRequest(), DefaultPortConfig(), probe)
		if err != nil {
			t.Fatalf("busy=%d: unexpected error: %v", busy, err)
		}
		if len(plan.Conflicts) != 1 || !strings.Contains(plan.Conflicts[0], fmt.Sprintf("port %d", busy)) {
			t.Fatalf("busy=%d: expected single conflict for %d, got %v", busy, busy, plan.Conflicts)
		}
		// With AutoAllocate, picks alternative without conflict.
		cfg := DefaultPortConfig()
		cfg.AutoAllocate = true
		autoPlan, err := AllocatePortsWithProbe(fullPortRequest(), cfg, probe)
		if err != nil {
			t.Fatalf("busy=%d auto: unexpected error: %v", busy, err)
		}
		if len(autoPlan.Conflicts) != 0 {
			t.Fatalf("busy=%d auto: unexpected conflicts %v", busy, autoPlan.Conflicts)
		}
		for _, e := range autoPlan.Entries {
			if e.AllocatedPort == busy {
				t.Fatalf("busy=%d auto: component %s still assigned occupied port", busy, e.Component)
			}
		}
	}
}

func TestAllocatePortsMultipleOccupied(t *testing.T) {
	busySet := map[int]bool{9100: true, 9101: true, 9090: true, 8080: true}
	probe := PortProbe{
		CheckListening:  func(_ string, port int) bool { return busySet[port] },
		IsServiceActive: func(string) bool { return false },
		IdentifyOwner:   func(int) string { return "docker container web-app" },
	}
	cfg := DefaultPortConfig()
	cfg.AutoAllocate = true
	plan, err := AllocatePortsWithProbe(fullPortRequest(), cfg, probe)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(plan.Conflicts) != 0 {
		t.Fatalf("unexpected conflicts: %v", plan.Conflicts)
	}
	if plan.NodeExporter.AllocatedPort != 9102 {
		t.Errorf("NodeExporter = %d, want 9102", plan.NodeExporter.AllocatedPort)
	}
	if plan.Prometheus.AllocatedPort != 9091 {
		t.Errorf("Prometheus = %d, want 9091", plan.Prometheus.AllocatedPort)
	}
	if plan.Cadvisor.AllocatedPort != 8081 {
		t.Errorf("Cadvisor = %d, want 8081", plan.Cadvisor.AllocatedPort)
	}
}

func TestAllocatePortsIPv4AndIPv6AndLocalhostConflicts(t *testing.T) {
	tmp := t.TempDir()
	// 0x238C = 9100, 0x1F90 = 8080, state 0A = TCP_LISTEN.
	tcp4 := filepath.Join(tmp, "tcp")
	tcp6 := filepath.Join(tmp, "tcp6")
	_ = os.WriteFile(tcp4, []byte("  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n   0: 0100007F:238C 00000000:0000 0A 00000000:00000000 00:00000000 00000000 0 0 111 1 0 100 0 0 -1\n"), 0o644)
	_ = os.WriteFile(tcp6, []byte("  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n   0: 00000000000000000000000001000000:1F90 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000 0 0 222 1 0 100 0 0 -1\n"), 0o644)

	probe := PortProbe{
		ProcNetTCPPaths: []string{tcp4, tcp6},
		CheckListening:  func(string, int) bool { return false },
		IsServiceActive: func(string) bool { return false },
		IdentifyOwner:   func(int) string { return "unknown" },
	}
	plan, err := AllocatePortsWithProbe(fullPortRequest(), DefaultPortConfig(), probe)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !plan.NodeExporter.Occupied || plan.NodeExporter.Owner != "unknown" {
		t.Errorf("expected IPv4 localhost 9100 conflict with unknown owner, got %+v", plan.NodeExporter)
	}
	if !plan.Cadvisor.Occupied {
		t.Errorf("expected IPv6 8080 conflict, got %+v", plan.Cadvisor)
	}
}

func TestAllocatePortsManagedServiceAllowedAndDockerOwnerReported(t *testing.T) {
	probe := PortProbe{
		CheckListening: func(_ string, port int) bool {
			return port == 9100 || port == 8080
		},
		IsServiceActive: func(unit string) bool {
			return unit == Versions.NodeExporter.ServiceName+".service"
		},
		IdentifyOwner: func(port int) string {
			if port == 8080 {
				return "docker container reverse-proxy"
			}
			return "unknown"
		},
	}
	plan, err := AllocatePortsWithProbe(fullPortRequest(), DefaultPortConfig(), probe)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !plan.NodeExporter.ManagedService {
		t.Errorf("expected Node Exporter on 9100 to be treated as managed service")
	}
	if len(plan.Conflicts) != 1 || !strings.Contains(plan.Conflicts[0], "docker container reverse-proxy") {
		t.Errorf("expected docker owner conflict on 8080, got %v", plan.Conflicts)
	}
}

func TestAllocatePortsCustomOverrideAndPrometheusTargetConsistency(t *testing.T) {
	cfg := PortConfig{
		NodeExporterPort:    19100,
		PrometheusPort:      19090,
		CadvisorPort:        18080,
		ProcessExporterPort: 19256,
		BindHost:            "127.0.0.1",
	}
	probe := PortProbe{
		CheckListening:  func(string, int) bool { return false },
		IsServiceActive: func(string) bool { return false },
	}
	plan, err := AllocatePortsWithProbe(fullPortRequest(), cfg, probe)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	targets := plan.BuildScrapeTargets(fullPortRequest())
	want := map[string]string{
		"prometheus":       "127.0.0.1:19090",
		"node_exporter":    "127.0.0.1:19100",
		"cadvisor":         "127.0.0.1:18080",
		"process_exporter": "127.0.0.1:19256",
	}
	for _, tgt := range targets {
		if len(tgt.Targets) != 1 || tgt.Targets[0] != want[tgt.JobName] {
			t.Errorf("target %s = %v, want [%s]", tgt.JobName, tgt.Targets, want[tgt.JobName])
		}
	}
}

func TestAllocatePortsInvalidRange(t *testing.T) {
	cfg := PortConfig{NodeExporterPort: 70000}
	if _, err := AllocatePortsWithProbe(fullPortRequest(), cfg, PortProbe{}); err == nil {
		t.Fatal("expected error for invalid port 70000")
	}
}

func TestRevalidatePortBeforeStartTOCTOU(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	port := ln.Addr().(*net.TCPAddr).Port

	ap := AllocatedPort{
		Component:     "Node Exporter",
		AllocatedPort: port,
		BindHost:      "127.0.0.1",
		Address:       fmt.Sprintf("127.0.0.1:%d", port),
	}
	probe := PortProbe{
		CheckListening: func(host string, p int) bool { return p == port },
		IdentifyOwner:  func(int) string { return "pid 9999 (late-binder)" },
	}
	if err := RevalidatePortBeforeStart(ap, probe); err == nil {
		t.Fatal("expected TOCTOU conflict error when port becomes occupied before start")
	}
	// Managed existing service is permitted to rebind idempotently.
	ap.ManagedService = true
	if err := RevalidatePortBeforeStart(ap, probe); err != nil {
		t.Fatalf("unexpected error for managed service: %v", err)
	}
}
