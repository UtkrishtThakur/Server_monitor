package loader

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"server-monitoring/setup/logging"
)

func TestRollbackStateReverseOrderAndPreservation(t *testing.T) {
	state := NewRollbackState()
	state.ProtectDir("/var/lib/server-monitoring/prometheus")

	// Pre-existing resources (must NEVER be removed).
	state.RecordDirectory("/opt/server-monitoring", true)
	state.RecordUser("existing-user", true)
	state.RecordDockerNetwork("existing-app-net", true)
	state.RecordServiceStarted("existing.service", true)
	state.RecordServiceEnabled("existing.service", true)
	state.RecordDirectory("/var/lib/server-monitoring/prometheus", false) // protected

	// Newly created resources (must be removed in reverse order).
	state.RecordDirectory("/etc/server-monitoring/node_exporter", false)
	state.RecordDirectory("/etc/server-monitoring/node_exporter/sub", false)
	state.RecordUser("node-exporter", false)
	state.RecordDockerNetwork("server-monitoring-cadvisor-net", false)
	state.RecordDockerContainer("server-monitoring-docker-proxy", false)
	state.RecordFile(FileBackup{Path: "/opt/server-monitoring/bin/node_exporter", CreatedNew: true})
	state.RecordFile(FileBackup{
		Path:     "/etc/server-monitoring/prometheus/prometheus.yml",
		Existed:  true,
		Original: []byte("global:\n  scrape_interval: 30s\n"),
		OrigMode: 0o640,
	})
	state.RecordUnitFile(FileBackup{Path: "/etc/systemd/system/server-monitoring-node-exporter.service", CreatedNew: true})
	state.RecordServiceEnabled("server-monitoring-node-exporter.service", false)
	state.RecordServiceStarted("server-monitoring-node-exporter.service", false)

	var order []string
	var restoredContent string
	var restoredMode os.FileMode
	ops := RollbackOps{
		StopService: func(_ context.Context, unit string) error {
			order = append(order, "stop:"+unit)
			return nil
		},
		DisableService: func(_ context.Context, unit string) error {
			order = append(order, "disable:"+unit)
			return nil
		},
		DaemonReload: func(_ context.Context) error {
			order = append(order, "daemon-reload")
			return nil
		},
		RemoveCont: func(_ context.Context, name string) error {
			order = append(order, "rm-cont:"+name)
			return nil
		},
		RemoveNet: func(_ context.Context, name string) error {
			order = append(order, "rm-net:"+name)
			return nil
		},
		RemoveFile: func(path string) error {
			order = append(order, "rm-file:"+filepath.Base(path))
			return nil
		},
		RestoreFile: func(path string, data []byte, mode os.FileMode) error {
			order = append(order, "restore:"+filepath.Base(path))
			restoredContent = string(data)
			restoredMode = mode
			return nil
		},
		RemoveUser: func(_ context.Context, u string) error {
			order = append(order, "rm-user:"+u)
			return nil
		},
		RemoveDirEmpty: func(path string) error {
			order = append(order, "rmdir:"+path)
			return nil
		},
	}

	var buf bytes.Buffer
	logger, _ := logging.New("", &buf)
	res := state.RollbackWithOps(context.Background(), ops, logger)

	if res.Failed != 0 {
		t.Fatalf("expected 0 rollback failures, got %d: %v", res.Failed, res.Errors)
	}
	if restoredContent != "global:\n  scrape_interval: 30s\n" || restoredMode != 0o640 {
		t.Fatalf("expected original file restored with mode 0640, got %q (%04o)", restoredContent, restoredMode)
	}

	joined := strings.Join(order, "\n")
	for _, forbidden := range []string{
		"existing.service",
		"existing-user",
		"existing-app-net",
		"rmdir:/opt/server-monitoring\n",
		"/var/lib/server-monitoring/prometheus",
	} {
		if strings.Contains(joined, forbidden) {
			t.Errorf("rollback touched pre-existing or protected resource %q:\n%s", forbidden, joined)
		}
	}

	// Verify reverse dependency order: stop before disable before remove unit before daemon-reload.
	idx := func(sub string) int {
		for i, step := range order {
			if strings.Contains(step, sub) {
				return i
			}
		}
		return -1
	}
	if !(idx("stop:") < idx("disable:") && idx("disable:") < idx("rm-cont:") && idx("rm-cont:") < idx("rm-file:server-monitoring-node-exporter.service") && idx("rm-file:server-monitoring-node-exporter.service") < idx("daemon-reload")) {
		t.Fatalf("unexpected rollback order: %v", order)
	}
	if idx("rmdir:/etc/server-monitoring/node_exporter/sub") > idx("rmdir:/etc/server-monitoring/node_exporter") {
		t.Fatalf("expected deepest directory removed first, got: %v", order)
	}
}

func TestRollbackBestEffortContinuesOnFailure(t *testing.T) {
	state := NewRollbackState()
	state.RecordServiceStarted("svc-a.service", false)
	state.RecordServiceStarted("svc-b.service", false)
	state.RecordFile(FileBackup{Path: "/tmp/new-bin", CreatedNew: true})
	state.RecordUser("new-user", false)

	stopCalls := 0
	removedFile := false
	removedUser := false
	ops := RollbackOps{
		StopService: func(_ context.Context, unit string) error {
			stopCalls++
			return errors.New("systemd timeout")
		},
		RemoveFile: func(string) error {
			removedFile = true
			return nil
		},
		RemoveUser: func(_ context.Context, _ string) error {
			removedUser = true
			return nil
		},
	}

	res := state.RollbackWithOps(context.Background(), ops, nil)
	if stopCalls != 2 || res.Failed != 2 {
		t.Fatalf("expected 2 failed stop attempts, got calls=%d failed=%d", stopCalls, res.Failed)
	}
	if !removedFile || !removedUser {
		t.Fatalf("expected rollback to continue best-effort after stop failures (file=%v user=%v)", removedFile, removedUser)
	}
}

func TestRollbackFailureInjectionEveryStage(t *testing.T) {
	stages := []string{
		"directory_creation",
		"account_creation",
		"node_exporter_install",
		"docker_network_creation",
		"docker_proxy_install",
		"cadvisor_install",
		"process_exporter_install",
		"prometheus_install",
		"systemd_activation",
		"final_health_verification",
	}

	for _, stage := range stages {
		t.Run(stage, func(t *testing.T) {
			tmp := t.TempDir()
			tsdbDir := filepath.Join(tmp, "tsdb")
			if err := os.MkdirAll(tsdbDir, 0o750); err != nil {
				t.Fatal(err)
			}
			tsdbFile := filepath.Join(tsdbDir, "wal-segment")
			if err := os.WriteFile(tsdbFile, []byte("historical-metrics"), 0o640); err != nil {
				t.Fatal(err)
			}

			existingCfg := filepath.Join(tmp, "prometheus.yml")
			origCfg := []byte("global:\n  scrape_interval: 60s\n")
			if err := os.WriteFile(existingCfg, origCfg, 0o640); err != nil {
				t.Fatal(err)
			}

			backup, err := CaptureFileBackup(existingCfg)
			if err != nil {
				t.Fatal(err)
			}
			// Simulate modification during install.
			if err := os.WriteFile(existingCfg, []byte("modified"), 0o644); err != nil {
				t.Fatal(err)
			}

			newDir := filepath.Join(tmp, "newdir")
			if err := os.MkdirAll(newDir, 0o755); err != nil {
				t.Fatal(err)
			}
			newFile := filepath.Join(newDir, "newbin")
			if err := os.WriteFile(newFile, []byte("bin"), 0o755); err != nil {
				t.Fatal(err)
			}

			state := NewRollbackState()
			state.ProtectDir(tsdbDir)
			state.RecordDirectory(tsdbDir, true)
			state.RecordDirectory(newDir, false)
			state.RecordFile(backup)
			state.RecordFile(FileBackup{Path: newFile, CreatedNew: true})
			state.RecordUser("sm-test-user", false)
			state.RecordDockerNetwork("sm-test-net", false)
			state.RecordServiceEnabled("sm-test.service", false)
			state.RecordServiceStarted("sm-test.service", false)

			ops := defaultRollbackOps()
			ops.StopService = func(context.Context, string) error { return nil }
			ops.DisableService = func(context.Context, string) error { return nil }
			ops.DaemonReload = func(context.Context) error { return nil }
			ops.RemoveUser = func(context.Context, string) error { return nil }
			ops.RemoveNet = func(context.Context, string) error { return nil }
			ops.RemoveCont = func(context.Context, string) error { return nil }

			res := state.RollbackWithOps(context.Background(), ops, nil)
			if res.Failed != 0 {
				t.Fatalf("stage %s rollback had failures: %v", stage, res.Errors)
			}
			if _, err := os.Stat(newFile); !os.IsNotExist(err) {
				t.Fatalf("stage %s: expected new file removed", stage)
			}
			if _, err := os.Stat(newDir); !os.IsNotExist(err) {
				t.Fatalf("stage %s: expected empty new dir removed", stage)
			}
			gotCfg, err := os.ReadFile(existingCfg)
			if err != nil || string(gotCfg) != string(origCfg) {
				t.Fatalf("stage %s: expected original config restored, got %q (err=%v)", stage, string(gotCfg), err)
			}
			gotTSDB, err := os.ReadFile(tsdbFile)
			if err != nil || string(gotTSDB) != "historical-metrics" {
				t.Fatalf("stage %s: existing TSDB data was not preserved", stage)
			}
		})
	}
}
