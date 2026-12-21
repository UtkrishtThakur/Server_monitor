package process

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"server-monitoring/port-viewer/internal/discovery"
)

func TestExtractSocketInode(t *testing.T) {
	tests := []struct {
		target string
		inode  uint64
		ok     bool
	}{
		{"socket:[12345]", 12345, true},
		{"socket:[9876543210]", 9876543210, true},
		{"socket:[0]", 0, false},
		{"socket:[]", 0, false},
		{"socket:[abc]", 0, false},
		{"pipe:[12345]", 0, false},
		{"/dev/null", 0, false},
		{"anon_inode:[eventpoll]", 0, false},
		{"", 0, false},
	}

	for _, tc := range tests {
		gotInode, gotOK := ExtractSocketInode(tc.target)
		if gotInode != tc.inode || gotOK != tc.ok {
			t.Errorf("ExtractSocketInode(%q) = (%d, %v), want (%d, %v)",
				tc.target, gotInode, gotOK, tc.inode, tc.ok)
		}
	}
}

func makeFakeProcess(t *testing.T, procRoot, pid, comm, exe, uid string, fds map[string]string) {
	t.Helper()
	pidDir := filepath.Join(procRoot, pid)
	fdDir := filepath.Join(pidDir, "fd")
	if err := os.MkdirAll(fdDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if comm != "" {
		if err := os.WriteFile(filepath.Join(pidDir, "comm"), []byte(comm+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if exe != "" {
		if err := os.Symlink(exe, filepath.Join(pidDir, "exe")); err != nil {
			t.Fatal(err)
		}
	}
	if uid != "" {
		status := fmt.Sprintf("Name:\t%s\nUid:\t%s\t%s\t%s\t%s\n", comm, uid, uid, uid, uid)
		if err := os.WriteFile(filepath.Join(pidDir, "status"), []byte(status), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	// Plant fake secrets to verify cmdline/environ are never surfaced.
	_ = os.WriteFile(filepath.Join(pidDir, "cmdline"), []byte("app\x00--secret=TOPSECRET\x00"), 0o644)
	_ = os.WriteFile(filepath.Join(pidDir, "environ"), []byte("API_KEY=DO_NOT_LEAK\x00"), 0o644)

	for fdName, target := range fds {
		if err := os.Symlink(target, filepath.Join(fdDir, fdName)); err != nil {
			t.Fatal(err)
		}
	}
}

func TestAttributeCorrelationSharedInodeAndMultipleSockets(t *testing.T) {
	procRoot := t.TempDir()

	// Process 100 owns two different sockets (inodes 5001 and 5002),
	// and has a duplicated fd pointing to inode 5001 (must be deduplicated).
	makeFakeProcess(t, procRoot, "100", "nginx", "/usr/sbin/nginx", "33", map[string]string{
		"3": "socket:[5001]",
		"4": "socket:[5001]",
		"5": "socket:[5002]",
		"6": "pipe:[9999]",
	})
	// Process 200 shares inode 5001 with process 100 (e.g. forked worker).
	makeFakeProcess(t, procRoot, "200", "nginx", "/usr/sbin/nginx", "33", map[string]string{
		"3": "socket:[5001]",
	})
	// Non-PID entry should be ignored.
	if err := os.MkdirAll(filepath.Join(procRoot, "self", "fd"), 0o755); err != nil {
		t.Fatal(err)
	}

	sockets := []discovery.Socket{
		{Protocol: discovery.ProtocolTCP, Address: "0.0.0.0", Port: 443, State: discovery.StateListening, Inode: 5001},
		{Protocol: discovery.ProtocolTCP, Address: "0.0.0.0", Port: 80, State: discovery.StateListening, Inode: 5002},
		{Protocol: discovery.ProtocolUDP, Address: "0.0.0.0", Port: 53, State: discovery.StateBound, Inode: 99999},
		{Protocol: discovery.ProtocolTCP, Address: "127.0.0.1", Port: 9999, State: discovery.StateListening, Inode: 0},
	}

	lookup := func(uid string) (string, error) {
		if uid == "33" {
			return "www-data", nil
		}
		return "", fmt.Errorf("unknown uid %s", uid)
	}

	got, err := AttributeWithLookup(context.Background(), procRoot, sockets, lookup)
	if err != nil {
		t.Fatalf("AttributeWithLookup failed: %v", err)
	}

	want := []AttributedSocket{
		{
			Socket: sockets[1],
			Owner:  Info{PID: "100", ProcessName: "nginx", Executable: "/usr/sbin/nginx", User: "www-data"},
		},
		{
			Socket: sockets[0],
			Owner:  Info{PID: "100", ProcessName: "nginx", Executable: "/usr/sbin/nginx", User: "www-data"},
		},
		{
			Socket: sockets[0],
			Owner:  Info{PID: "200", ProcessName: "nginx", Executable: "/usr/sbin/nginx", User: "www-data"},
		},
		{
			Socket: sockets[3],
			Owner:  UnknownInfo(),
		},
		{
			Socket: sockets[2],
			Owner:  UnknownInfo(),
		},
	}

	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v\nwant %+v", got, want)
	}
	if unattr := CountUnattributed(got); unattr != 2 {
		t.Fatalf("CountUnattributed(got) = %d, want 2", unattr)
	}

	for _, entry := range got {
		joined := strings.Join([]string{entry.Owner.PID, entry.Owner.ProcessName, entry.Owner.Executable, entry.Owner.User}, " ")
		if strings.Contains(joined, "TOPSECRET") || strings.Contains(joined, "DO_NOT_LEAK") {
			t.Fatalf("leaked secret from cmdline/environ in %q", joined)
		}
	}
}

func TestAttributeToleratesInaccessibleAndDisappearingProcesses(t *testing.T) {
	procRoot := t.TempDir()

	// Process 10 has no fd directory (simulates process exiting or missing fd dir).
	if err := os.MkdirAll(filepath.Join(procRoot, "10"), 0o755); err != nil {
		t.Fatal(err)
	}

	// Process 20 has an unreadable fd directory (skipped when running non-root).
	unreadableFD := filepath.Join(procRoot, "20", "fd")
	if err := os.MkdirAll(unreadableFD, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("socket:[7001]", filepath.Join(unreadableFD, "3")); err != nil {
		t.Fatal(err)
	}
	if os.Geteuid() != 0 {
		if err := os.Chmod(unreadableFD, 0o000); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(unreadableFD, 0o755) })
	}

	// Process 30 matched fd inode 7002, but its comm/exe/status vanished before reading.
	if err := os.MkdirAll(filepath.Join(procRoot, "30", "fd"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("socket:[7002]", filepath.Join(procRoot, "30", "fd", "3")); err != nil {
		t.Fatal(err)
	}

	// Process 40 is healthy and owns inode 7003, with a numeric UID that fails lookup.
	makeFakeProcess(t, procRoot, "40", "worker", "/opt/app/worker", "12345", map[string]string{
		"3": "socket:[7003]",
	})

	sockets := []discovery.Socket{
		{Protocol: discovery.ProtocolTCP, Address: "127.0.0.1", Port: 7001, State: discovery.StateListening, Inode: 7001},
		{Protocol: discovery.ProtocolTCP, Address: "127.0.0.1", Port: 7002, State: discovery.StateListening, Inode: 7002},
		{Protocol: discovery.ProtocolTCP, Address: "127.0.0.1", Port: 7003, State: discovery.StateListening, Inode: 7003},
	}

	failLookup := func(uid string) (string, error) {
		return "", fmt.Errorf("not found")
	}

	got, err := AttributeWithLookup(context.Background(), procRoot, sockets, failLookup)
	if err != nil {
		t.Fatalf("AttributeWithLookup should not abort on inaccessible/disappearing processes: %v", err)
	}
	if len(got) != 3 {
		t.Fatalf("expected 3 attributed sockets, got %d (%+v)", len(got), got)
	}

	if os.Geteuid() != 0 && got[0].Owner != UnknownInfo() {
		t.Errorf("expected unknown owner for unreadable fd process 20, got %+v", got[0].Owner)
	}
	want30 := Info{PID: "30", ProcessName: UnknownValue, Executable: UnknownValue, User: UnknownValue}
	if got[1].Owner != want30 {
		t.Errorf("expected partial unknown owner for vanishing process 30, got %+v", got[1].Owner)
	}
	want40 := Info{PID: "40", ProcessName: "worker", Executable: "/opt/app/worker", User: "12345"}
	if got[2].Owner != want40 {
		t.Errorf("expected numeric UID fallback for process 40, got %+v", got[2].Owner)
	}
}
