// Package discovery reads Linux /proc/net socket tables and extracts
// listening TCP sockets and bound UDP sockets.
package discovery

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

const (
	// ProtocolTCP identifies TCP sockets.
	ProtocolTCP = "tcp"
	// ProtocolUDP identifies UDP sockets.
	ProtocolUDP = "udp"

	// StateListening identifies TCP sockets in the kernel LISTEN state (0x0A).
	StateListening = "listening"
	// StateBound identifies unconnected UDP sockets bound to a local port (0x07).
	StateBound = "bound"

	tcpStateListen = "0A"
	udpStateBound  = "07"
)

// Socket represents a single discovered TCP listening or UDP bound socket.
type Socket struct {
	Protocol string
	Address  string
	Port     uint16
	State    string
	Inode    uint64
	UID      uint32
}

type tableSpec struct {
	relPath  string
	protocol string
	isIPv6   bool
	optional bool
}

var procNetTables = []tableSpec{
	{relPath: "net/tcp", protocol: ProtocolTCP, isIPv6: false, optional: false},
	{relPath: "net/tcp6", protocol: ProtocolTCP, isIPv6: true, optional: true},
	{relPath: "net/udp", protocol: ProtocolUDP, isIPv6: false, optional: false},
	{relPath: "net/udp6", protocol: ProtocolUDP, isIPv6: true, optional: true},
}

// Discover reads TCP/UDP IPv4 and IPv6 tables under procRoot and returns all
// matching listening TCP sockets and bound UDP sockets sorted deterministically.
// IPv6 tables are treated as optional when missing (e.g. IPv6 disabled).
func Discover(ctx context.Context, procRoot string) ([]Socket, error) {
	if procRoot == "" {
		return nil, errors.New("proc root path must not be empty")
	}

	var sockets []Socket
	for _, spec := range procNetTables {
		if err := ctx.Err(); err != nil {
			return nil, err
		}

		path := filepath.Join(procRoot, spec.relPath)
		parsed, err := ParseProcNetFile(path, spec.protocol, spec.isIPv6)
		if err != nil {
			if spec.optional && errors.Is(err, os.ErrNotExist) {
				continue
			}
			return nil, fmt.Errorf("read %s: %w", path, err)
		}
		sockets = append(sockets, parsed...)
	}

	SortSockets(sockets)
	return sockets, nil
}

// SortSockets orders sockets deterministically by protocol, port, address, state, and inode.
func SortSockets(sockets []Socket) {
	sort.Slice(sockets, func(i, j int) bool {
		if sockets[i].Protocol != sockets[j].Protocol {
			return sockets[i].Protocol < sockets[j].Protocol
		}
		if sockets[i].Port != sockets[j].Port {
			return sockets[i].Port < sockets[j].Port
		}
		if sockets[i].Address != sockets[j].Address {
			return sockets[i].Address < sockets[j].Address
		}
		if sockets[i].State != sockets[j].State {
			return sockets[i].State < sockets[j].State
		}
		return sockets[i].Inode < sockets[j].Inode
	})
}

// ParseProcNetFile opens and parses a single /proc/net/{tcp,tcp6,udp,udp6} file.
func ParseProcNetFile(path, protocol string, isIPv6 bool) ([]Socket, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	return ParseProcNet(f, protocol, isIPv6)
}

// ParseProcNet parses /proc/net socket table content from r for the given
// protocol ("tcp" or "udp") and address family. Malformed data lines are
// skipped safely.
func ParseProcNet(r io.Reader, protocol string, isIPv6 bool) ([]Socket, error) {
	if protocol != ProtocolTCP && protocol != ProtocolUDP {
		return nil, fmt.Errorf("unsupported protocol: %q", protocol)
	}

	scanner := bufio.NewScanner(r)
	// Allow comfortably long lines without failing on unexpected spacing.
	buf := make([]byte, 0, 16*1024)
	scanner.Buffer(buf, 1024*1024)

	var sockets []Socket
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || isHeaderLine(line) {
			continue
		}

		sock, ok := parseProcNetLine(line, protocol, isIPv6)
		if !ok {
			continue
		}
		sockets = append(sockets, sock)
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	return sockets, nil
}

func isHeaderLine(line string) bool {
	return strings.HasPrefix(line, "sl ") || strings.Contains(line, "local_address")
}

func parseProcNetLine(line, protocol string, isIPv6 bool) (Socket, bool) {
	fields := strings.Fields(line)
	// Standard /proc/net rows contain at least 10 columns:
	// 0:sl 1:local_address 2:rem_address 3:st 4:tx:rx 5:tr:when 6:retrnsmt 7:uid 8:timeout 9:inode
	if len(fields) < 10 {
		return Socket{}, false
	}

	stateHex := strings.ToUpper(fields[3])
	var state string
	switch protocol {
	case ProtocolTCP:
		if stateHex != tcpStateListen {
			return Socket{}, false
		}
		state = StateListening
	case ProtocolUDP:
		// Linux represents unconnected bound UDP sockets with state 0x07 (TCP_CLOSE).
		// Connected outbound UDP sockets (state 0x01) are intentionally excluded.
		if stateHex != udpStateBound {
			return Socket{}, false
		}
		state = StateBound
	default:
		return Socket{}, false
	}

	addr, port, err := parseHexAddrPort(fields[1], isIPv6)
	if err != nil {
		return Socket{}, false
	}
	if protocol == ProtocolUDP && port == 0 {
		return Socket{}, false
	}

	uid64, err := strconv.ParseUint(fields[7], 10, 32)
	if err != nil {
		uid64 = 0
	}

	inode, err := strconv.ParseUint(fields[9], 10, 64)
	if err != nil {
		return Socket{}, false
	}

	return Socket{
		Protocol: protocol,
		Address:  addr,
		Port:     port,
		State:    state,
		Inode:    inode,
		UID:      uint32(uid64),
	}, true
}

func parseHexAddrPort(field string, isIPv6 bool) (string, uint16, error) {
	addrHex, portHex, ok := strings.Cut(field, ":")
	if !ok || portHex == "" {
		return "", 0, fmt.Errorf("invalid address:port %q", field)
	}

	portVal, err := strconv.ParseUint(portHex, 16, 16)
	if err != nil {
		return "", 0, fmt.Errorf("invalid port %q: %w", portHex, err)
	}

	if isIPv6 {
		addr, err := parseIPv6Hex(addrHex)
		if err != nil {
			return "", 0, err
		}
		return addr, uint16(portVal), nil
	}

	addr, err := parseIPv4Hex(addrHex)
	if err != nil {
		return "", 0, err
	}
	return addr, uint16(portVal), nil
}

func parseIPv4Hex(addrHex string) (string, error) {
	if len(addrHex) != 8 {
		return "", fmt.Errorf("invalid IPv4 hex length %d", len(addrHex))
	}
	val, err := strconv.ParseUint(addrHex, 16, 32)
	if err != nil {
		return "", fmt.Errorf("invalid IPv4 hex %q: %w", addrHex, err)
	}
	var b [4]byte
	// Linux /proc/net prints each 32-bit address word in host byte order.
	binary.NativeEndian.PutUint32(b[:], uint32(val))
	return netip.AddrFrom4(b).String(), nil
}

func parseIPv6Hex(addrHex string) (string, error) {
	if len(addrHex) != 32 {
		return "", fmt.Errorf("invalid IPv6 hex length %d", len(addrHex))
	}
	var b [16]byte
	for i := 0; i < 4; i++ {
		chunk := addrHex[i*8 : (i+1)*8]
		val, err := strconv.ParseUint(chunk, 16, 32)
		if err != nil {
			return "", fmt.Errorf("invalid IPv6 word %q: %w", chunk, err)
		}
		// Linux /proc/net prints four 32-bit words, each in host byte order.
		binary.NativeEndian.PutUint32(b[i*4:(i+1)*4], uint32(val))
	}
	// netip.AddrFrom16 preserves IPv4-mapped IPv6 addresses (e.g. ::ffff:127.0.0.1).
	return netip.AddrFrom16(b).String(), nil
}
