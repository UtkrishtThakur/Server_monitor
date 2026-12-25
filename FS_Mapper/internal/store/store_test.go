package store

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"server-monitoring/fs-mapper/internal/scanner"
)

func TestCleanPathRejectsTraversalAndNullBytes(t *testing.T) {
	bad := []string{
		"/opt/../etc/shadow",
		"../etc/passwd",
		"/opt/a\x00b",
	}
	for _, p := range bad {
		if _, err := CleanPath(p); !errors.Is(err, ErrInvalidPath) {
			t.Errorf("CleanPath(%q) expected ErrInvalidPath, got %v", p, err)
		}
	}
	got, err := CleanPath("/opt//app/")
	if err != nil || got != "/opt/app" {
		t.Fatalf("CleanPath('/opt//app/') = (%q, %v), want ('/opt/app', nil)", got, err)
	}
}

func TestAtomicSaveLoadAndDepthClamp(t *testing.T) {
	dir := t.TempDir()
	st := New(dir)

	snap := &scanner.Snapshot{
		Summary: scanner.Summary{GeneratedAt: 1700000000, TotalDirs: 2, TotalFiles: 1, TotalBytes: 42},
		Root: &scanner.Node{
			Name:        "/",
			Path:        "/",
			Type:        "dir",
			Size:        42,
			HasChildren: true,
			Children: []*scanner.Node{
				{
					Name:        "opt",
					Path:        "/opt",
					Type:        "dir",
					Size:        42,
					HasChildren: true,
					Children: []*scanner.Node{
						{Name: "file.txt", Path: "/opt/file.txt", Type: "file", Size: 42},
					},
				},
			},
		},
	}

	if err := st.Save(snap); err != nil {
		t.Fatalf("Save failed: %v", err)
	}
	for _, name := range []string{"tree.json", "meta.json"} {
		if _, err := os.Stat(filepath.Join(dir, name)); err != nil {
			t.Fatalf("expected %s to exist: %v", name, err)
		}
	}

	st2 := New(dir)
	if err := st2.Load(); err != nil {
		t.Fatalf("Load failed: %v", err)
	}
	sub, ok := st2.Tree("/", 1)
	if !ok || len(sub.Children) != 1 || len(sub.Children[0].Children) != 0 {
		t.Fatalf("expected depth=1 tree without grandchildren, got %+v", sub)
	}
	children, ok := st2.Children("/opt")
	if !ok || len(children) != 1 || children[0].Name != "file.txt" {
		t.Fatalf("unexpected children of /opt: %+v", children)
	}
}
