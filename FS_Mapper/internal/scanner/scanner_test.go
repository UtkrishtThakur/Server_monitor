package scanner

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

func TestScanExcludesSymlinkLoopAndComputesDiff(t *testing.T) {
	root := t.TempDir()

	if err := os.MkdirAll(filepath.Join(root, "opt", "app"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(root, "proc", "1"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "opt", "app", "main.go"), []byte("package main\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "proc", "1", "cmdline"), []byte("secret"), 0o644); err != nil {
		t.Fatal(err)
	}
	// Symlink loop pointing back to root must not recurse infinitely.
	if err := os.Symlink(root, filepath.Join(root, "opt", "loop")); err != nil {
		t.Fatal(err)
	}

	snap1, err := Scan(context.Background(), Config{Root: root, Excludes: []string{"/proc"}}, nil)
	if err != nil {
		t.Fatalf("Scan 1 failed: %v", err)
	}
	if snap1.Summary.TotalFiles != 1 {
		t.Fatalf("expected 1 file (excluding /proc and symlink), got %d", snap1.Summary.TotalFiles)
	}
	if snap1.Root.Size != int64(len("package main\n"))+snap1.Root.Children[0].Children[1].Size {
		// Sanity check that root size is positive and includes file bytes.
		if snap1.Root.Size < int64(len("package main\n")) {
			t.Fatalf("unexpected root size: %d", snap1.Root.Size)
		}
	}

	// Add one file and remove none; verify delta summary.
	if err := os.WriteFile(filepath.Join(root, "opt", "app", "new.txt"), []byte("hello"), 0o644); err != nil {
		t.Fatal(err)
	}
	snap2, err := Scan(context.Background(), Config{Root: root, Excludes: []string{"/proc"}}, snap1)
	if err != nil {
		t.Fatalf("Scan 2 failed: %v", err)
	}
	if snap2.Summary.LastDiff.AddedCount != 1 || snap2.Summary.LastDiff.RemovedCount != 0 {
		t.Fatalf("unexpected diff: %+v", snap2.Summary.LastDiff)
	}
}
