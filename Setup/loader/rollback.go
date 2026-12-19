package loader

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"server-monitoring/setup/logging"
)

// FileBackup captures the state of a file before this installation modified it.
type FileBackup struct {
	Path       string
	Existed    bool
	Original   []byte
	OrigMode   os.FileMode
	CreatedNew bool
}

// TrackedResource records whether a named resource existed before installation.
type TrackedResource struct {
	Name       string
	Existed    bool
	CreatedNew bool
}

// RollbackResult summarizes every action attempted during rollback.
type RollbackResult struct {
	Attempted int
	Succeeded int
	Failed    int
	Errors    []string
	Actions   []string
}

// RollbackState records all resources created or modified during a single installation
// attempt so failures can be rolled back in reverse dependency order without touching
// pre-existing host resources or historical TSDB data.
type RollbackState struct {
	Directories      []TrackedResource
	Users            []TrackedResource
	Files            []FileBackup
	UnitFiles        []FileBackup
	ServicesStarted  []TrackedResource
	ServicesEnabled  []TrackedResource
	DockerContainers []TrackedResource
	DockerNetworks   []TrackedResource
	DockerImages     []TrackedResource
	ProtectedDirs    map[string]bool
	unitChanged      bool
}

// NewRollbackState initializes an empty RollbackState.
func NewRollbackState() *RollbackState {
	return &RollbackState{
		ProtectedDirs: make(map[string]bool),
	}
}

// ProtectDir marks a directory (such as a pre-existing Prometheus TSDB path) so rollback
// never attempts to remove it or its contents.
func (s *RollbackState) ProtectDir(path string) {
	if s == nil || path == "" {
		return
	}
	s.ProtectedDirs[filepath.Clean(path)] = true
}

// RecordDirectory tracks a directory that was created (or already existed) during install.
func (s *RollbackState) RecordDirectory(path string, existed bool) {
	if s == nil {
		return
	}
	s.Directories = append(s.Directories, TrackedResource{
		Name:       filepath.Clean(path),
		Existed:    existed,
		CreatedNew: !existed,
	})
}

// RecordUser tracks a system user account created (or already present) during install.
func (s *RollbackState) RecordUser(username string, existed bool) {
	if s == nil {
		return
	}
	s.Users = append(s.Users, TrackedResource{
		Name:       username,
		Existed:    existed,
		CreatedNew: !existed,
	})
}

// RecordFile tracks a regular file created or replaced during install, capturing its
// original content and mode if it existed beforehand.
func (s *RollbackState) RecordFile(backup FileBackup) {
	if s == nil {
		return
	}
	s.Files = append(s.Files, backup)
}

// RecordUnitFile tracks a systemd unit file created or replaced during install.
func (s *RollbackState) RecordUnitFile(backup FileBackup) {
	if s == nil {
		return
	}
	s.UnitFiles = append(s.UnitFiles, backup)
	s.unitChanged = true
}

// RecordServiceStarted tracks a systemd service started by this installation.
func (s *RollbackState) RecordServiceStarted(unitName string, alreadyRunning bool) {
	if s == nil {
		return
	}
	s.ServicesStarted = append(s.ServicesStarted, TrackedResource{
		Name:       unitName,
		Existed:    alreadyRunning,
		CreatedNew: !alreadyRunning,
	})
}

// RecordServiceEnabled tracks a systemd service enabled by this installation.
func (s *RollbackState) RecordServiceEnabled(unitName string, alreadyEnabled bool) {
	if s == nil {
		return
	}
	s.ServicesEnabled = append(s.ServicesEnabled, TrackedResource{
		Name:       unitName,
		Existed:    alreadyEnabled,
		CreatedNew: !alreadyEnabled,
	})
}

// RecordDockerContainer tracks a Docker container created by this installation.
func (s *RollbackState) RecordDockerContainer(name string, existed bool) {
	if s == nil {
		return
	}
	s.DockerContainers = append(s.DockerContainers, TrackedResource{
		Name:       name,
		Existed:    existed,
		CreatedNew: !existed,
	})
}

// RecordDockerNetwork tracks a Docker network created by this installation.
func (s *RollbackState) RecordDockerNetwork(name string, existed bool) {
	if s == nil {
		return
	}
	s.DockerNetworks = append(s.DockerNetworks, TrackedResource{
		Name:       name,
		Existed:    existed,
		CreatedNew: !existed,
	})
}

// RecordDockerImage tracks a Docker image pulled by this installation (for optional reporting/cleanup).
func (s *RollbackState) RecordDockerImage(ref string, existed bool) {
	if s == nil {
		return
	}
	s.DockerImages = append(s.DockerImages, TrackedResource{
		Name:       ref,
		Existed:    existed,
		CreatedNew: !existed,
	})
}

// RollbackOps abstracts side-effecting cleanup operations so failure-injection tests
// can exercise every rollback path without mutating the host.
type RollbackOps struct {
	StopService    func(ctx context.Context, unit string) error
	DisableService func(ctx context.Context, unit string) error
	DaemonReload   func(ctx context.Context) error
	RemoveFile     func(path string) error
	RestoreFile    func(path string, data []byte, mode os.FileMode) error
	RemoveDirEmpty func(path string) error
	RemoveUser     func(ctx context.Context, username string) error
	RemoveNet      func(ctx context.Context, name string) error
	RemoveCont     func(ctx context.Context, name string) error
}

func defaultRollbackOps() RollbackOps {
	return RollbackOps{
		StopService: func(ctx context.Context, unit string) error {
			return exec.CommandContext(ctx, "systemctl", "stop", unit).Run()
		},
		DisableService: func(ctx context.Context, unit string) error {
			return exec.CommandContext(ctx, "systemctl", "disable", unit).Run()
		},
		DaemonReload: func(ctx context.Context) error {
			return exec.CommandContext(ctx, "systemctl", "daemon-reload").Run()
		},
		RemoveFile: os.Remove,
		RestoreFile: func(path string, data []byte, mode os.FileMode) error {
			tmp := path + ".rollback.tmp"
			if err := os.WriteFile(tmp, data, mode); err != nil {
				return err
			}
			return os.Rename(tmp, path)
		},
		RemoveDirEmpty: os.Remove,
		RemoveUser: func(ctx context.Context, username string) error {
			if path, err := exec.LookPath("userdel"); err == nil {
				return exec.CommandContext(ctx, path, username).Run()
			}
			if path, err := exec.LookPath("deluser"); err == nil {
				return exec.CommandContext(ctx, path, username).Run()
			}
			return fmt.Errorf("neither userdel nor deluser found")
		},
		RemoveNet: func(ctx context.Context, name string) error {
			return exec.CommandContext(ctx, "docker", "network", "rm", name).Run()
		},
		RemoveCont: func(ctx context.Context, name string) error {
			return exec.CommandContext(ctx, "docker", "rm", "-f", name).Run()
		},
	}
}

// Rollback executes best-effort cleanup of resources created or modified during this
// installation in reverse dependency order.
func (s *RollbackState) Rollback(ctx context.Context, logger *logging.Logger) RollbackResult {
	return s.RollbackWithOps(ctx, defaultRollbackOps(), logger)
}

// RollbackWithOps runs rollback using the provided operations implementation.
func (s *RollbackState) RollbackWithOps(ctx context.Context, ops RollbackOps, logger *logging.Logger) RollbackResult {
	var res RollbackResult
	if s == nil {
		return res
	}
	clog := logger.WithComponent("rollback")

	record := func(desc string, err error) {
		res.Attempted++
		if err != nil {
			res.Failed++
			msg := fmt.Sprintf("%s: %v", desc, err)
			res.Errors = append(res.Errors, msg)
			clog.Warn("Rollback step failed: %s", msg)
			return
		}
		res.Succeeded++
		res.Actions = append(res.Actions, desc)
		clog.Info("Rollback step succeeded: %s", desc)
	}

	stepCtx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()

	// 1. Stop services started by this installation (reverse order).
	for i := len(s.ServicesStarted) - 1; i >= 0; i-- {
		svc := s.ServicesStarted[i]
		if !svc.CreatedNew {
			clog.Info("Preserving pre-existing running service: %s", svc.Name)
			continue
		}
		if ops.StopService != nil {
			record("stop service "+svc.Name, ops.StopService(stepCtx, svc.Name))
		}
	}

	// 2. Disable services enabled by this installation (reverse order).
	for i := len(s.ServicesEnabled) - 1; i >= 0; i-- {
		svc := s.ServicesEnabled[i]
		if !svc.CreatedNew {
			clog.Info("Preserving pre-existing enabled service: %s", svc.Name)
			continue
		}
		if ops.DisableService != nil {
			record("disable service "+svc.Name, ops.DisableService(stepCtx, svc.Name))
		}
	}

	// 3. Remove newly created containers (reverse order).
	for i := len(s.DockerContainers) - 1; i >= 0; i-- {
		c := s.DockerContainers[i]
		if !c.CreatedNew {
			clog.Info("Preserving pre-existing container: %s", c.Name)
			continue
		}
		if ops.RemoveCont != nil {
			record("remove container "+c.Name, ops.RemoveCont(stepCtx, c.Name))
		}
	}

	// 4. Restore replaced or remove newly created systemd unit files.
	unitModified := false
	for i := len(s.UnitFiles) - 1; i >= 0; i-- {
		uf := s.UnitFiles[i]
		if uf.Existed {
			if ops.RestoreFile != nil {
				record("restore unit file "+uf.Path, ops.RestoreFile(uf.Path, uf.Original, uf.OrigMode))
				unitModified = true
			}
		} else if uf.CreatedNew {
			if ops.RemoveFile != nil {
				record("remove unit file "+uf.Path, ops.RemoveFile(uf.Path))
				unitModified = true
			}
		}
	}

	if (unitModified || s.unitChanged) && ops.DaemonReload != nil {
		record("systemctl daemon-reload", ops.DaemonReload(stepCtx))
	}

	// 5. Remove newly created Docker networks (reverse order).
	for i := len(s.DockerNetworks) - 1; i >= 0; i-- {
		netRes := s.DockerNetworks[i]
		if !netRes.CreatedNew {
			clog.Info("Preserving pre-existing Docker network: %s", netRes.Name)
			continue
		}
		if ops.RemoveNet != nil {
			record("remove Docker network "+netRes.Name, ops.RemoveNet(stepCtx, netRes.Name))
		}
	}

	// 6. Restore replaced or remove newly created binaries and config files.
	for i := len(s.Files) - 1; i >= 0; i-- {
		fb := s.Files[i]
		if fb.Existed {
			if ops.RestoreFile != nil {
				record("restore file "+fb.Path, ops.RestoreFile(fb.Path, fb.Original, fb.OrigMode))
			}
		} else if fb.CreatedNew {
			if ops.RemoveFile != nil {
				record("remove file "+fb.Path, ops.RemoveFile(fb.Path))
			}
		}
	}

	// 7. Remove newly created service accounts (reverse order).
	for i := len(s.Users) - 1; i >= 0; i-- {
		u := s.Users[i]
		if !u.CreatedNew {
			clog.Info("Preserving pre-existing user: %s", u.Name)
			continue
		}
		if ops.RemoveUser != nil {
			record("remove user "+u.Name, ops.RemoveUser(stepCtx, u.Name))
		}
	}

	// 8. Remove newly created directories only when empty and unprotected (deepest first).
	dirs := make([]TrackedResource, len(s.Directories))
	copy(dirs, s.Directories)
	sort.SliceStable(dirs, func(i, j int) bool {
		return len(dirs[i].Name) > len(dirs[j].Name)
	})
	seenDirs := make(map[string]bool)
	for _, d := range dirs {
		clean := filepath.Clean(d.Name)
		if seenDirs[clean] || !d.CreatedNew {
			continue
		}
		seenDirs[clean] = true
		if s.ProtectedDirs[clean] {
			clog.Info("Skipping protected directory during rollback: %s", clean)
			continue
		}
		if ops.RemoveDirEmpty != nil {
			err := ops.RemoveDirEmpty(clean)
			if err != nil && (os.IsNotExist(err) || strings.Contains(strings.ToLower(err.Error()), "not empty")) {
				clog.Info("Keeping directory %s (%v)", clean, err)
				continue
			}
			record("remove empty directory "+clean, err)
		}
	}

	return res
}

// CaptureFileBackup reads path's existing content and permissions before modification.
func CaptureFileBackup(path string) (FileBackup, error) {
	info, err := os.Stat(path)
	if err != nil {
		if os.IsNotExist(err) {
			return FileBackup{Path: path, Existed: false, CreatedNew: true}, nil
		}
		return FileBackup{}, err
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return FileBackup{}, err
	}
	return FileBackup{
		Path:     path,
		Existed:  true,
		Original: data,
		OrigMode: info.Mode().Perm(),
	}, nil
}
