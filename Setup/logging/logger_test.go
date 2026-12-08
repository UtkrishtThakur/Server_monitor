package logging

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLoggerWritesAndAppends(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "nested", "setup.log")

	var term1 bytes.Buffer
	l1, err := New(logPath, &term1)
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}
	l1.Info("Setup started")
	l1.Warn("Sample warning")
	l1.Success("All targets healthy")
	l1.WithComponent("node_exporter").DryRun("Would download Node Exporter")
	l1.Debug("Hidden on terminal by default")
	if err := l1.Close(); err != nil {
		t.Fatalf("Close failed: %v", err)
	}

	if !strings.Contains(term1.String(), "[INFO] [setup] Setup started") {
		t.Fatalf("expected INFO in terminal output, got %q", term1.String())
	}
	if !strings.Contains(term1.String(), "[SUCCESS] [setup] All targets healthy") {
		t.Fatalf("expected SUCCESS in terminal output, got %q", term1.String())
	}
	if strings.Contains(term1.String(), "Hidden on terminal by default") {
		t.Fatalf("expected DEBUG not on terminal by default, got %q", term1.String())
	}

	var term2 bytes.Buffer
	l2, err := New(logPath, &term2)
	if err != nil {
		t.Fatalf("second New failed: %v", err)
	}
	l2.WithComponent("prometheus").Error("Failure occurred: token=supersecret123")
	if err := l2.Close(); err != nil {
		t.Fatalf("second Close failed: %v", err)
	}

	raw, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatalf("ReadFile failed: %v", err)
	}
	content := string(raw)

	for _, want := range []string{
		"[INFO] [setup] Setup started",
		"[WARN] [setup] Sample warning",
		"[SUCCESS] [setup] All targets healthy",
		"[DRY-RUN] [node_exporter] Would download Node Exporter",
		"[DEBUG] [setup] Hidden on terminal by default",
		"[ERROR] [prometheus] Failure occurred: token=[REDACTED]",
	} {
		if !strings.Contains(content, want) {
			t.Errorf("expected log file to contain %q, got:\n%s", want, content)
		}
	}
	if strings.Contains(content, "supersecret123") {
		t.Fatalf("secret leaked into log file: %s", content)
	}
}
