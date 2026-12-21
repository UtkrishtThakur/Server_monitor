package discovery

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestParseTCPv4ListenFilteringAndMalformedLines(t *testing.T) {
	fixture := strings.Join([]string{
		"  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode",
		"   0: 00000000:01BB 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 12345 1 0000000000000000 100 0 0 10 0",
		"   1: 0100007F:2429 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 23456 1 0000000000000000 100 0 0 10 0",
		"   2: 0A00020F:9C40 08080808:01BB 01 00000000:00000000 02:00000010 00000000  1000        0 34567 1 0000000000000000 20 4 30 10 -1",
		"   3: 0A00020F:9C41 01010101:0050 06 00000000:00000000 03:00000500 00000000     0        0 0 3 0000000000000000",
		"   4: 0A00020F:9C42 01010101:0050 02 00000000:00000000 01:00000020 00000000  1000        0 45678 1 0000000000000000",
		"   malformed line missing columns",
		"   5: NOTHEX:0050 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 55555 1 0",
		"   6: 00000000:0050 00000000:0000 0A 00000000:00000000 00:00000000 00000000    33        0 67890 1 0",
		"",
	}, "\n")

	got, err := ParseProcNet(strings.NewReader(fixture), ProtocolTCP, false)
	if err != nil {
		t.Fatalf("ParseProcNet returned unexpected error: %v", err)
	}

	want := []Socket{
		{Protocol: ProtocolTCP, Address: "0.0.0.0", Port: 443, State: StateListening, Inode: 12345, UID: 0},
		{Protocol: ProtocolTCP, Address: "127.0.0.1", Port: 9257, State: StateListening, Inode: 23456, UID: 1000},
		{Protocol: ProtocolTCP, Address: "0.0.0.0", Port: 80, State: StateListening, Inode: 67890, UID: 33},
	}

	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got sockets %+v, want %+v", got, want)
	}
}

func TestParseTCPv6Addresses(t *testing.T) {
	fixture := strings.Join([]string{
		"  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode",
		"   0: 00000000000000000000000000000000:0016 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1001 1 0",
		"   1: 00000000000000000000000001000000:1F90 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000  1001        0 1002 1 0",
		"   2: 0000000000000000FFFF00000100007F:2382 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000  1001        0 1003 1 0",
		"   3: 0000000000000000FFFF000000000000:0BB8 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1004 1 0",
		"   4: B80D0120000000000000000001000000:01BB 00000000000000000000000000000000:0000 01 00000000:00000000 00:00000000 00000000     0        0 1005 1 0",
	}, "\n")

	got, err := ParseProcNet(strings.NewReader(fixture), ProtocolTCP, true)
	if err != nil {
		t.Fatalf("ParseProcNet returned unexpected error: %v", err)
	}

	want := []Socket{
		{Protocol: ProtocolTCP, Address: "::", Port: 22, State: StateListening, Inode: 1001, UID: 0},
		{Protocol: ProtocolTCP, Address: "::1", Port: 8080, State: StateListening, Inode: 1002, UID: 1001},
		{Protocol: ProtocolTCP, Address: "::ffff:127.0.0.1", Port: 9090, State: StateListening, Inode: 1003, UID: 1001},
		{Protocol: ProtocolTCP, Address: "::ffff:0.0.0.0", Port: 3000, State: StateListening, Inode: 1004, UID: 0},
	}

	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got sockets %+v, want %+v", got, want)
	}
}

func TestParseUDPv4BoundFiltering(t *testing.T) {
	fixture := strings.Join([]string{
		"   sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops",
		"  100: 00000000:0035 00000000:0000 07 00000000:00000000 00:00000000 00000000   101        0 2001 2 0 0",
		"  101: 0100007F:007B 00000000:0000 07 00000000:00000000 00:00000000 00000000     0        0 2002 2 0 0",
		"  102: 00000000:0000 00000000:0000 07 00000000:00000000 00:00000000 00000000     0        0 2003 2 0 0",
		"  103: 0A00020F:C350 08080808:0035 01 00000000:00000000 00:00000000 00000000  1000        0 2004 2 0 0",
	}, "\n")

	got, err := ParseProcNet(strings.NewReader(fixture), ProtocolUDP, false)
	if err != nil {
		t.Fatalf("ParseProcNet returned unexpected error: %v", err)
	}

	want := []Socket{
		{Protocol: ProtocolUDP, Address: "0.0.0.0", Port: 53, State: StateBound, Inode: 2001, UID: 101},
		{Protocol: ProtocolUDP, Address: "127.0.0.1", Port: 123, State: StateBound, Inode: 2002, UID: 0},
	}

	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got sockets %+v, want %+v", got, want)
	}
}

func TestParseUDPv6Addresses(t *testing.T) {
	fixture := strings.Join([]string{
		"  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops",
		"   0: 00000000000000000000000000000000:14E9 00000000000000000000000000000000:0000 07 00000000:00000000 00:00000000 00000000   105        0 3001 2 0 0",
		"   1: 00000000000000000000000001000000:0035 00000000000000000000000000000000:0000 07 00000000:00000000 00:00000000 00000000     0        0 3002 2 0 0",
		"   2: 0000000000000000FFFF00000100007F:1F40 00000000000000000000000000000000:0000 07 00000000:00000000 00:00000000 00000000  1000        0 3003 2 0 0",
		"   3: 00000000000000000000000001000000:9999 00000000000000000000000001000000:0035 01 00000000:00000000 00:00000000 00000000  1000        0 3004 2 0 0",
	}, "\n")

	got, err := ParseProcNet(strings.NewReader(fixture), ProtocolUDP, true)
	if err != nil {
		t.Fatalf("ParseProcNet returned unexpected error: %v", err)
	}

	want := []Socket{
		{Protocol: ProtocolUDP, Address: "::", Port: 5353, State: StateBound, Inode: 3001, UID: 105},
		{Protocol: ProtocolUDP, Address: "::1", Port: 53, State: StateBound, Inode: 3002, UID: 0},
		{Protocol: ProtocolUDP, Address: "::ffff:127.0.0.1", Port: 8000, State: StateBound, Inode: 3003, UID: 1000},
	}

	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got sockets %+v, want %+v", got, want)
	}
}

func TestDiscoverHandlesOptionalIPv6AndErrors(t *testing.T) {
	procRoot := t.TempDir()
	netDir := filepath.Join(procRoot, "net")
	if err := os.MkdirAll(netDir, 0o755); err != nil {
		t.Fatal(err)
	}

	tcpContent := "  sl  local_address rem_address st tx_queue rx_queue tr tm->when retrnsmt uid timeout inode\n" +
		"   0: 00000000:01BB 00000000:0000 0A 00000000:00000000 00:00000000 00000000 0 0 111 1 0\n"
	udpContent := "  sl  local_address rem_address st tx_queue rx_queue tr tm->when retrnsmt uid timeout inode\n" +
		"   0: 00000000:0035 00000000:0000 07 00000000:00000000 00:00000000 00000000 0 0 222 1 0\n"

	if err := os.WriteFile(filepath.Join(netDir, "tcp"), []byte(tcpContent), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(netDir, "udp"), []byte(udpContent), 0o644); err != nil {
		t.Fatal(err)
	}

	// Missing tcp6 and udp6 should be tolerated gracefully.
	sockets, err := Discover(context.Background(), procRoot)
	if err != nil {
		t.Fatalf("Discover failed with missing optional IPv6 tables: %v", err)
	}
	if len(sockets) != 2 {
		t.Fatalf("expected 2 sockets, got %d (%+v)", len(sockets), sockets)
	}

	// Missing required procRoot must return an error.
	if _, err := Discover(context.Background(), filepath.Join(procRoot, "nonexistent")); err == nil {
		t.Fatal("expected error for nonexistent proc root, got nil")
	}
}
