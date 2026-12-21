//go:build realhost

package tests

import (
	"context"
	"testing"
	"time"

	"server-monitoring/port-viewer/internal/discovery"
	"server-monitoring/port-viewer/internal/process"
)

// TestRealHostDiscovery exercises discovery and attribution against the live
// /proc filesystem. Run explicitly with: go test -tags=realhost ./tests/...
// Host-wide process attribution requires appropriate Linux permissions.
func TestRealHostDiscovery(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	sockets, err := discovery.Discover(ctx, "/proc")
	if err != nil {
		t.Fatalf("discovery failed on /proc: %v", err)
	}
	attributed, err := process.Attribute(ctx, "/proc", sockets)
	if err != nil {
		t.Fatalf("attribution failed on /proc: %v", err)
	}
	t.Logf("discovered %d sockets (%d attributed entries) on host /proc", len(sockets), len(attributed))
}
