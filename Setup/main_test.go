package main

import (
	"bytes"
	"strings"
	"testing"

	"server-monitoring/setup/loader"
)

func TestParseArgsModesAndErrors(t *testing.T) {
	var buf bytes.Buffer

	cfg, err := parseArgs(nil, &buf)
	if err != nil {
		t.Fatalf("default parseArgs failed: %v", err)
	}
	if cfg.Mode != loader.ModeNormal || cfg.ShowHelp {
		t.Fatalf("unexpected default config: %+v", cfg)
	}

	cfg, err = parseArgs([]string{"--detect-only"}, &buf)
	if err != nil {
		t.Fatalf("--detect-only failed: %v", err)
	}
	if cfg.Mode != loader.ModeDetectOnly {
		t.Fatalf("expected ModeDetectOnly, got %v", cfg.Mode)
	}

	cfg, err = parseArgs([]string{"--dry-run"}, &buf)
	if err != nil {
		t.Fatalf("--dry-run failed: %v", err)
	}
	if cfg.Mode != loader.ModeDryRun {
		t.Fatalf("expected ModeDryRun, got %v", cfg.Mode)
	}

	cfg, err = parseArgs([]string{"--dry-run", "--port-viewer-port", "19257"}, &buf)
	if err != nil {
		t.Fatalf("--dry-run --port-viewer-port failed: %v", err)
	}
	if cfg.Mode != loader.ModeDryRun || cfg.Ports.PortViewerPort != 19257 {
		t.Fatalf("unexpected port-viewer config: %+v", cfg)
	}

	buf.Reset()
	cfg, err = parseArgs([]string{"--help"}, &buf)
	if err != nil {
		t.Fatalf("--help failed: %v", err)
	}
	if !cfg.ShowHelp {
		t.Fatal("expected ShowHelp=true")
	}
	for _, want := range []string{"--detect-only", "--dry-run", "--port-viewer-port", "Normal mode"} {
		if !strings.Contains(buf.String(), want) {
			t.Errorf("help output missing %q", want)
		}
	}

	if _, err := parseArgs([]string{"--detect-only", "--dry-run"}, &buf); err == nil {
		t.Fatal("expected mutual exclusivity error for --detect-only --dry-run")
	}
	if _, err := parseArgs([]string{"--unknown-flag"}, &buf); err == nil {
		t.Fatal("expected error for unknown flag")
	}
	if _, err := parseArgs([]string{"extra-arg"}, &buf); err == nil {
		t.Fatal("expected error for unexpected positional argument")
	}
}
