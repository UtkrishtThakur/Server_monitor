// Package scanner walks a Linux filesystem tree safely using Lstat and
// collects partition metadata, directory sizes, and delta summaries.
package scanner

import (
	"bufio"
	"context"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"
)

// DefaultExcludes lists pseudo-filesystems and noisy runtime dirs skipped by default.
var DefaultExcludes = []string{
	"/proc",
	"/sys",
	"/dev",
	"/run",
	"/tmp",
	"/var/lib/docker/overlay2",
	"/var/lib/containerd",
}

var pseudoFSTypes = map[string]bool{
	"proc":        true,
	"sysfs":       true,
	"devtmpfs":    true,
	"devpts":      true,
	"tmpfs":       true,
	"overlay":     true,
	"squashfs":    true,
	"cgroup":      true,
	"cgroup2":     true,
	"autofs":      true,
	"securityfs":  true,
	"debugfs":     true,
	"tracefs":     true,
	"configfs":    true,
	"pstore":      true,
	"bpf":         true,
	"mqueue":      true,
	"hugetlbfs":   true,
	"rpc_pipefs":  true,
	"nsfs":        true,
	"efivarfs":    true,
	"binfmt_misc": true,
	"ramfs":       true,
}

// Node represents a single file, directory, or symlink in the indexed tree.
type Node struct {
	Name        string  `json:"name"`
	Path        string  `json:"path"`
	Type        string  `json:"type"` // "dir", "file", "symlink"
	Size        int64   `json:"size"`
	Mode        string  `json:"mode"`
	MTime       int64   `json:"mtime"`
	HasChildren bool    `json:"hasChildren"`
	Children    []*Node `json:"children,omitempty"`
}

// Partition describes a mounted real filesystem.
type Partition struct {
	MountPoint string `json:"mountpoint"`
	FSType     string `json:"fstype"`
	TotalBytes uint64 `json:"total"`
	UsedBytes  uint64 `json:"used"`
	AvailBytes uint64 `json:"avail"`
}

// DiffSummary records lightweight delta information between scans.
type DiffSummary struct {
	AddedCount   int      `json:"addedCount"`
	RemovedCount int      `json:"removedCount"`
	Added        []string `json:"added,omitempty"`
	Removed      []string `json:"removed,omitempty"`
}

// Summary holds scan metadata without the full tree payload.
type Summary struct {
	GeneratedAt  int64       `json:"generatedAt"`
	DurationMs   int64       `json:"durationMs"`
	TotalDirs    int64       `json:"totalDirs"`
	TotalFiles   int64       `json:"totalFiles"`
	TotalBytes   int64       `json:"totalBytes"`
	SkippedPaths int64       `json:"skippedPaths"`
	Partitions   []Partition `json:"partitions"`
	LastDiff     DiffSummary `json:"lastDiff"`
}

// Snapshot combines the root tree node and its scan summary.
type Snapshot struct {
	Summary Summary `json:"summary"`
	Root    *Node   `json:"root"`
}

// Config controls scanner behavior.
type Config struct {
	Root     string   // Host filesystem mount inside container (e.g. "/hostfs")
	Excludes []string // Host paths (starting with "/") to exclude
	MaxDiff  int      // Max sample paths recorded in DiffSummary
}

// Scan walks cfg.Root using Lstat (never following symlinks) and returns a Snapshot.
// If prev is non-nil, LastDiff is computed against prev's indexed paths.
func Scan(ctx context.Context, cfg Config, prev *Snapshot) (*Snapshot, error) {
	start := time.Now()
	if cfg.Root == "" {
		cfg.Root = "/"
	}
	if cfg.MaxDiff <= 0 {
		cfg.MaxDiff = 25
	}
	excludes := normalizeExcludes(cfg.Excludes)

	var totalDirs, totalFiles, totalBytes, skipped int64
	currPaths := make(map[string]struct{}, 1024)

	var walk func(hostPath, logicalPath string) (*Node, error)
	walk = func(hostPath, logicalPath string) (*Node, error) {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if isExcluded(logicalPath, excludes) {
			skipped++
			return nil, nil
		}

		info, err := os.Lstat(hostPath)
		if err != nil {
			skipped++
			return nil, nil
		}

		name := info.Name()
		if logicalPath == "/" {
			name = "/"
		}

		node := &Node{
			Name:  name,
			Path:  logicalPath,
			Mode:  info.Mode().String(),
			MTime: info.ModTime().UTC().Unix(),
		}
		currPaths[logicalPath] = struct{}{}

		// Never follow symlinks to prevent infinite loops.
		if info.Mode()&os.ModeSymlink != 0 {
			node.Type = "symlink"
			node.Size = info.Size()
			return node, nil
		}

		if !info.IsDir() {
			node.Type = "file"
			node.Size = info.Size()
			totalFiles++
			totalBytes += info.Size()
			return node, nil
		}

		node.Type = "dir"
		totalDirs++

		entries, err := os.ReadDir(hostPath)
		if err != nil {
			skipped++
			return node, nil
		}

		var dirSize int64
		for _, entry := range entries {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			childName := entry.Name()
			childLogical := path.Join(logicalPath, childName)
			if logicalPath == "/" {
				childLogical = "/" + childName
			}
			if isExcluded(childLogical, excludes) {
				skipped++
				continue
			}
			childHost := filepath.Join(hostPath, childName)
			child, err := walk(childHost, childLogical)
			if err != nil {
				return nil, err
			}
			if child == nil {
				continue
			}
			node.Children = append(node.Children, child)
			dirSize += child.Size
		}

		sort.Slice(node.Children, func(i, j int) bool {
			if node.Children[i].Type != node.Children[j].Type {
				if node.Children[i].Type == "dir" {
					return true
				}
				if node.Children[j].Type == "dir" {
					return false
				}
			}
			return node.Children[i].Name < node.Children[j].Name
		})

		node.Size = dirSize
		node.HasChildren = len(node.Children) > 0
		return node, nil
	}

	rootNode, err := walk(cfg.Root, "/")
	if err != nil {
		return nil, err
	}
	if rootNode == nil {
		rootNode = &Node{Name: "/", Path: "/", Type: "dir"}
	}

	diff := computeDiff(prev, currPaths, cfg.MaxDiff)
	partitions := DetectPartitions(cfg.Root)

	return &Snapshot{
		Summary: Summary{
			GeneratedAt:  time.Now().UTC().Unix(),
			DurationMs:   time.Since(start).Milliseconds(),
			TotalDirs:    totalDirs,
			TotalFiles:   totalFiles,
			TotalBytes:   totalBytes,
			SkippedPaths: skipped,
			Partitions:   partitions,
			LastDiff:     diff,
		},
		Root: rootNode,
	}, nil
}

// DetectPartitions reads <root>/proc/mounts (falling back to /proc/mounts) and
// returns disk usage stats for real mounted host block partitions, skipping
// single-file bind mounts (e.g. /etc/hostname, /etc/hosts, /etc/resolv.conf)
// and pseudo-filesystems.
func DetectPartitions(root string) []Partition {
	mountsPath := filepath.Join(root, "proc", "mounts")
	f, err := os.Open(mountsPath)
	if err != nil {
		f, err = os.Open("/proc/mounts")
		if err != nil {
			return []Partition{}
		}
	}
	defer f.Close()

	seenMount := make(map[string]bool)
	seenDev := make(map[string]bool)
	var parts []Partition
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) < 3 {
			continue
		}
		dev := fields[0]
		mnt := fields[1]
		fstype := fields[2]
		if pseudoFSTypes[fstype] || strings.HasPrefix(fstype, "fuse.") {
			continue
		}
		if isSingleFileBindMount(mnt) {
			continue
		}
		if seenMount[mnt] {
			continue
		}
		// Deduplicate multiple bind mounts of the same block device (keep first/primary).
		if strings.HasPrefix(dev, "/dev/") && seenDev[dev] {
			continue
		}

		statPath := mnt
		if root != "/" && root != "" {
			statPath = filepath.Join(root, strings.TrimPrefix(mnt, "/"))
		}
		info, statErr := os.Stat(statPath)
		if statErr != nil || !info.IsDir() {
			continue
		}
		var st syscall.Statfs_t
		if err := syscall.Statfs(statPath, &st); err != nil {
			continue
		}
		total := st.Blocks * uint64(st.Bsize)
		if total == 0 {
			continue
		}
		seenMount[mnt] = true
		if strings.HasPrefix(dev, "/dev/") {
			seenDev[dev] = true
		}
		avail := st.Bavail * uint64(st.Bsize)
		free := st.Bfree * uint64(st.Bsize)
		used := uint64(0)
		if total >= free {
			used = total - free
		}
		parts = append(parts, Partition{
			MountPoint: mnt,
			FSType:     fstype,
			TotalBytes: total,
			UsedBytes:  used,
			AvailBytes: avail,
		})
	}
	sort.Slice(parts, func(i, j int) bool {
		return parts[i].MountPoint < parts[j].MountPoint
	})
	return parts
}

func isSingleFileBindMount(mnt string) bool {
	switch mnt {
	case "/etc/hostname", "/etc/hosts", "/etc/resolv.conf", "/etc/machine-id":
		return true
	}
	for _, prefix := range []string{"/hostfs", "/data/fs-map", "/var/lib/docker", "/snap"} {
		if mnt == prefix || strings.HasPrefix(mnt, prefix+"/") {
			return true
		}
	}
	return false
}

func computeDiff(prev *Snapshot, curr map[string]struct{}, maxSample int) DiffSummary {
	if prev == nil || prev.Root == nil {
		return DiffSummary{}
	}
	prevPaths := make(map[string]struct{}, len(curr))
	var collect func(n *Node)
	collect = func(n *Node) {
		if n == nil {
			return
		}
		prevPaths[n.Path] = struct{}{}
		for _, c := range n.Children {
			collect(c)
		}
	}
	collect(prev.Root)

	var diff DiffSummary
	for p := range curr {
		if _, ok := prevPaths[p]; !ok {
			diff.AddedCount++
			if len(diff.Added) < maxSample {
				diff.Added = append(diff.Added, p)
			}
		}
	}
	for p := range prevPaths {
		if _, ok := curr[p]; !ok {
			diff.RemovedCount++
			if len(diff.Removed) < maxSample {
				diff.Removed = append(diff.Removed, p)
			}
		}
	}
	sort.Strings(diff.Added)
	sort.Strings(diff.Removed)
	return diff
}

func normalizeExcludes(raw []string) []string {
	out := make([]string, 0, len(raw))
	for _, p := range raw {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		if !strings.HasPrefix(p, "/") {
			p = "/" + p
		}
		out = append(out, path.Clean(p))
	}
	return out
}

func isExcluded(logicalPath string, excludes []string) bool {
	for _, ex := range excludes {
		if logicalPath == ex || strings.HasPrefix(logicalPath, ex+"/") {
			return true
		}
	}
	return false
}
