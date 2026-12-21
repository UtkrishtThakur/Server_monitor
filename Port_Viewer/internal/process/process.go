// Package process correlates discovered socket inodes with Linux host
// processes by scanning /proc/[PID]/fd and reading minimal metadata
// (comm, exe, and UID from status). Command-line arguments and environment
// variables are never read.
package process

import (
	"bufio"
	"context"
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"server-monitoring/port-viewer/internal/discovery"
)

// UnknownValue is used when an owning process or metadata field cannot be determined.
const UnknownValue = "unknown"

// Info holds minimal metadata about a process owning a socket.
type Info struct {
	PID         string
	ProcessName string
	Executable  string
	User        string
}

// AttributedSocket pairs a discovered socket with one owning process
// (or an explicit unknown owner if no process could be matched).
type AttributedSocket struct {
	Socket discovery.Socket
	Owner  Info
}

// UserLookupFunc resolves a numeric UID string to a username.
type UserLookupFunc func(uid string) (string, error)

// UnknownInfo returns an Info struct representing an unattributed socket owner.
func UnknownInfo() Info {
	return Info{
		PID:         UnknownValue,
		ProcessName: UnknownValue,
		Executable:  UnknownValue,
		User:        UnknownValue,
	}
}

// CountUnattributed returns the number of entries whose process attribution
// fell back to UnknownValue (for example due to inaccessible /proc/[PID]/fd/*
// entries, exiting processes, or inode 0 sockets).
func CountUnattributed(entries []AttributedSocket) int {
	count := 0
	for _, entry := range entries {
		if entry.Owner.PID == UnknownValue {
			count++
		}
	}
	return count
}

// ExtractSocketInode extracts a socket inode from a /proc/[PID]/fd symlink
// target of the form "socket:[12345]". Zero or malformed inodes return false.
func ExtractSocketInode(target string) (uint64, bool) {
	const prefix = "socket:["
	const suffix = "]"
	if !strings.HasPrefix(target, prefix) || !strings.HasSuffix(target, suffix) {
		return 0, false
	}
	numStr := target[len(prefix) : len(target)-len(suffix)]
	if numStr == "" {
		return 0, false
	}
	inode, err := strconv.ParseUint(numStr, 10, 64)
	if err != nil || inode == 0 {
		return 0, false
	}
	return inode, true
}

// Attribute correlates sockets with owning processes under procRoot using the
// OS user lookup table for UID-to-username resolution.
func Attribute(ctx context.Context, procRoot string, sockets []discovery.Socket) ([]AttributedSocket, error) {
	return AttributeWithLookup(ctx, procRoot, sockets, defaultUserLookup)
}

func defaultUserLookup(uid string) (string, error) {
	u, err := user.LookupId(uid)
	if err != nil {
		return "", err
	}
	return u.Username, nil
}

// AttributeWithLookup correlates sockets with owning processes under procRoot
// using the provided UID lookup function. Per-process permission errors and
// races (processes exiting mid-scan) are tolerated without aborting the scan.
func AttributeWithLookup(ctx context.Context, procRoot string, sockets []discovery.Socket, lookup UserLookupFunc) ([]AttributedSocket, error) {
	if procRoot == "" {
		return nil, fmt.Errorf("proc root path must not be empty")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if lookup == nil {
		lookup = defaultUserLookup
	}

	if len(sockets) == 0 {
		return nil, nil
	}

	wanted := make(map[uint64]struct{}, len(sockets))
	for _, s := range sockets {
		if s.Inode > 0 {
			wanted[s.Inode] = struct{}{}
		}
	}

	var ownersByInode map[uint64][]Info
	if len(wanted) > 0 {
		var err error
		ownersByInode, err = correlateInodes(ctx, procRoot, wanted, lookup)
		if err != nil {
			return nil, err
		}
	}

	result := make([]AttributedSocket, 0, len(sockets))
	for _, s := range sockets {
		owners := ownersByInode[s.Inode]
		if len(owners) == 0 {
			result = append(result, AttributedSocket{
				Socket: s,
				Owner:  UnknownInfo(),
			})
			continue
		}
		for _, owner := range owners {
			result = append(result, AttributedSocket{
				Socket: s,
				Owner:  owner,
			})
		}
	}

	sortAttributed(result)
	return result, nil
}

func correlateInodes(ctx context.Context, procRoot string, wanted map[uint64]struct{}, lookup UserLookupFunc) (map[uint64][]Info, error) {
	entries, err := os.ReadDir(procRoot)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", procRoot, err)
	}

	// Track inode -> set of unique PIDs (multiple PIDs may share a socket inode;
	// a single PID with duplicated fds pointing to the same inode is deduplicated).
	inodePIDs := make(map[uint64]map[string]struct{})
	matchedPIDs := make(map[string]struct{})

	for _, entry := range entries {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		name := entry.Name()
		if !isNumericPID(name) {
			continue
		}

		fdDir := filepath.Join(procRoot, name, "fd")
		fds, err := os.ReadDir(fdDir)
		if err != nil {
			// Process may have exited or we lack permission to inspect its fds.
			continue
		}

		for _, fd := range fds {
			target, err := os.Readlink(filepath.Join(fdDir, fd.Name()))
			if err != nil {
				continue
			}
			inode, ok := ExtractSocketInode(target)
			if !ok {
				continue
			}
			if _, needed := wanted[inode]; !needed {
				continue
			}
			if inodePIDs[inode] == nil {
				inodePIDs[inode] = make(map[string]struct{})
			}
			inodePIDs[inode][name] = struct{}{}
			matchedPIDs[name] = struct{}{}
		}
	}

	// Read metadata only for PIDs that actually matched a discovered socket.
	uidCache := make(map[string]string)
	pidInfo := make(map[string]Info, len(matchedPIDs))
	for pid := range matchedPIDs {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		pidInfo[pid] = readProcessInfo(procRoot, pid, uidCache, lookup)
	}

	ownersByInode := make(map[uint64][]Info, len(inodePIDs))
	for inode, pidSet := range inodePIDs {
		owners := make([]Info, 0, len(pidSet))
		for pid := range pidSet {
			owners = append(owners, pidInfo[pid])
		}
		sort.Slice(owners, func(i, j int) bool {
			return comparePID(owners[i].PID, owners[j].PID)
		})
		ownersByInode[inode] = owners
	}

	return ownersByInode, nil
}

func readProcessInfo(procRoot, pid string, uidCache map[string]string, lookup UserLookupFunc) Info {
	info := Info{
		PID:         pid,
		ProcessName: UnknownValue,
		Executable:  UnknownValue,
		User:        UnknownValue,
	}

	pidDir := filepath.Join(procRoot, pid)

	if comm, err := os.ReadFile(filepath.Join(pidDir, "comm")); err == nil {
		if name := strings.TrimSpace(string(comm)); name != "" {
			info.ProcessName = name
		}
	}

	if exe, err := os.Readlink(filepath.Join(pidDir, "exe")); err == nil {
		if trimmed := strings.TrimSpace(exe); trimmed != "" {
			info.Executable = trimmed
		}
	}

	if uid, ok := readRealUID(filepath.Join(pidDir, "status")); ok {
		if cached, found := uidCache[uid]; found {
			info.User = cached
		} else {
			resolved := uid
			if username, err := lookup(uid); err == nil && username != "" {
				resolved = username
			}
			uidCache[uid] = resolved
			info.User = resolved
		}
	}

	return info
}

// readRealUID parses the "Uid:" line in /proc/[PID]/status and returns the real UID.
func readRealUID(statusPath string) (string, bool) {
	f, err := os.Open(statusPath)
	if err != nil {
		return "", false
	}
	defer f.Close()

	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := scanner.Text()
		if !strings.HasPrefix(line, "Uid:") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) >= 2 && fields[1] != "" {
			return fields[1], true
		}
		return "", false
	}
	return "", false
}

func isNumericPID(name string) bool {
	if name == "" {
		return false
	}
	for i := 0; i < len(name); i++ {
		if name[i] < '0' || name[i] > '9' {
			return false
		}
	}
	return true
}

func comparePID(a, b string) bool {
	ai, aErr := strconv.Atoi(a)
	bi, bErr := strconv.Atoi(b)
	if aErr == nil && bErr == nil {
		return ai < bi
	}
	return a < b
}

func sortAttributed(entries []AttributedSocket) {
	sort.Slice(entries, func(i, j int) bool {
		si, sj := entries[i].Socket, entries[j].Socket
		if si.Protocol != sj.Protocol {
			return si.Protocol < sj.Protocol
		}
		if si.Port != sj.Port {
			return si.Port < sj.Port
		}
		if si.Address != sj.Address {
			return si.Address < sj.Address
		}
		if si.State != sj.State {
			return si.State < sj.State
		}
		if entries[i].Owner.PID != entries[j].Owner.PID {
			return comparePID(entries[i].Owner.PID, entries[j].Owner.PID)
		}
		return si.Inode < sj.Inode
	})
}
