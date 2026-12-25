// Package store provides atomic JSON persistence and a thread-safe in-memory
// path index for FS_Mapper snapshots.
package store

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"strings"
	"sync"

	"server-monitoring/fs-mapper/internal/scanner"
)

// ErrInvalidPath is returned when a requested path fails canonicalization or safety checks.
var ErrInvalidPath = errors.New("invalid path")

// Store holds the latest filesystem Snapshot in memory and persists it atomically.
type Store struct {
	dataDir string

	mu    sync.RWMutex
	snap  *scanner.Snapshot
	index map[string]*scanner.Node
}

// New creates a Store backed by dataDir.
func New(dataDir string) *Store {
	return &Store{
		dataDir: dataDir,
		index:   make(map[string]*scanner.Node),
	}
}

// CleanPath canonicalizes a logical path and rejects traversal or null bytes.
func CleanPath(raw string) (string, error) {
	if strings.ContainsRune(raw, 0) {
		return "", fmt.Errorf("%w: null byte rejected", ErrInvalidPath)
	}
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "/", nil
	}
	for _, seg := range strings.Split(raw, "/") {
		if seg == ".." {
			return "", fmt.Errorf("%w: path traversal rejected", ErrInvalidPath)
		}
	}
	if !strings.HasPrefix(raw, "/") {
		raw = "/" + raw
	}
	cleaned := path.Clean(raw)
	if !strings.HasPrefix(cleaned, "/") {
		return "", fmt.Errorf("%w: path must be rooted at /", ErrInvalidPath)
	}
	return cleaned, nil
}

// Load reads tree.json from dataDir into memory if present.
func (s *Store) Load() error {
	treePath := filepath.Join(s.dataDir, "tree.json")
	data, err := os.ReadFile(treePath)
	if err != nil {
		return err
	}
	var snap scanner.Snapshot
	if err := json.Unmarshal(data, &snap); err != nil {
		return fmt.Errorf("parse %s: %w", treePath, err)
	}
	s.setSnapshot(&snap)
	return nil
}

// Save persists snap atomically (temp file -> fsync -> rename) and updates memory.
func (s *Store) Save(snap *scanner.Snapshot) error {
	if snap == nil {
		return errors.New("snapshot must not be nil")
	}
	if err := os.MkdirAll(s.dataDir, 0o750); err != nil {
		return fmt.Errorf("create data dir %q: %w", s.dataDir, err)
	}
	if err := writeJSONAtomic(filepath.Join(s.dataDir, "tree.json"), snap); err != nil {
		return err
	}
	if err := writeJSONAtomic(filepath.Join(s.dataDir, "meta.json"), snap.Summary); err != nil {
		return err
	}
	s.setSnapshot(snap)
	return nil
}

func (s *Store) setSnapshot(snap *scanner.Snapshot) {
	idx := make(map[string]*scanner.Node, 1024)
	var visit func(n *scanner.Node)
	visit = func(n *scanner.Node) {
		if n == nil {
			return
		}
		idx[n.Path] = n
		for _, c := range n.Children {
			visit(c)
		}
	}
	visit(snap.Root)

	s.mu.Lock()
	s.snap = snap
	s.index = idx
	s.mu.Unlock()
}

// Snapshot returns the current snapshot pointer (may be nil before initial scan).
func (s *Store) Snapshot() *scanner.Snapshot {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.snap
}

// Summary returns the latest scan summary, or nil if no snapshot exists yet.
func (s *Store) Summary() *scanner.Summary {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.snap == nil {
		return nil
	}
	sum := s.snap.Summary
	return &sum
}

// Tree returns a depth-limited clone of the subtree rooted at logicalPath.
func (s *Store) Tree(logicalPath string, depth int) (*scanner.Node, bool) {
	if depth < 1 {
		depth = 1
	}
	if depth > 4 {
		depth = 4
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	node, ok := s.index[logicalPath]
	if !ok || node == nil {
		return nil, false
	}
	return cloneDepth(node, depth), true
}

// Children returns the direct children of logicalPath without grandchildren.
func (s *Store) Children(logicalPath string) ([]*scanner.Node, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	node, ok := s.index[logicalPath]
	if !ok || node == nil {
		return nil, false
	}
	out := make([]*scanner.Node, 0, len(node.Children))
	for _, c := range node.Children {
		out = append(out, &scanner.Node{
			Name:        c.Name,
			Path:        c.Path,
			Type:        c.Type,
			Size:        c.Size,
			Mode:        c.Mode,
			MTime:       c.MTime,
			HasChildren: c.HasChildren,
		})
	}
	return out, true
}

func cloneDepth(n *scanner.Node, depth int) *scanner.Node {
	cp := &scanner.Node{
		Name:        n.Name,
		Path:        n.Path,
		Type:        n.Type,
		Size:        n.Size,
		Mode:        n.Mode,
		MTime:       n.MTime,
		HasChildren: n.HasChildren,
	}
	if depth > 0 && len(n.Children) > 0 {
		cp.Children = make([]*scanner.Node, 0, len(n.Children))
		for _, c := range n.Children {
			cp.Children = append(cp.Children, cloneDepth(c, depth-1))
		}
	}
	return cp
}

func writeJSONAtomic(destPath string, v any) error {
	data, err := json.Marshal(v)
	if err != nil {
		return fmt.Errorf("marshal %s: %w", destPath, err)
	}
	dir := filepath.Dir(destPath)
	tmp, err := os.CreateTemp(dir, ".fsmap-*.tmp")
	if err != nil {
		return fmt.Errorf("create temp file in %s: %w", dir, err)
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write temp file: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("fsync temp file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temp file: %w", err)
	}
	if err := os.Chmod(tmpPath, 0o644); err != nil {
		return fmt.Errorf("chmod temp file: %w", err)
	}
	if err := os.Rename(tmpPath, destPath); err != nil {
		return fmt.Errorf("rename %s -> %s: %w", tmpPath, destPath, err)
	}
	cleanup = false
	return nil
}
