package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"server-monitoring/fs-mapper/internal/scanner"
	"server-monitoring/fs-mapper/internal/store"
)

func TestFSMapperEndpointsAndTraversalGuard(t *testing.T) {
	st := store.New(t.TempDir())
	_ = st.Save(&scanner.Snapshot{
		Summary: scanner.Summary{GeneratedAt: 1700000000, TotalDirs: 1, TotalFiles: 1, TotalBytes: 10},
		Root: &scanner.Node{
			Name:        "/",
			Path:        "/",
			Type:        "dir",
			Size:        10,
			HasChildren: true,
			Children: []*scanner.Node{
				{Name: "a.txt", Path: "/a.txt", Type: "file", Size: 10},
			},
		},
	})

	busy := false
	srv := httptest.NewServer(New(st, func() bool {
		if busy {
			return false
		}
		busy = true
		return true
	}).Handler())
	defer srv.Close()

	// Health
	h, err := http.Get(srv.URL + "/healthz")
	if err != nil || h.StatusCode != http.StatusOK {
		t.Fatalf("healthz failed: %v", err)
	}
	_ = h.Body.Close()

	// Summary
	sumResp, err := http.Get(srv.URL + "/api/fs/summary")
	if err != nil || sumResp.StatusCode != http.StatusOK {
		t.Fatalf("summary failed: %v", err)
	}
	_ = sumResp.Body.Close()

	// Traversal rejected
	bad, err := http.Get(srv.URL + "/api/fs/tree?path=/opt/../etc")
	if err != nil {
		t.Fatal(err)
	}
	_ = bad.Body.Close()
	if bad.StatusCode != http.StatusBadRequest {
		t.Fatalf("traversal returned %d, want 400", bad.StatusCode)
	}

	// Rescan: first 202, second 409
	r1, err := http.Post(srv.URL+"/api/fs/rescan", "application/json", nil)
	if err != nil {
		t.Fatal(err)
	}
	_ = r1.Body.Close()
	if r1.StatusCode != http.StatusAccepted {
		t.Fatalf("first rescan = %d, want 202", r1.StatusCode)
	}
	r2, err := http.Post(srv.URL+"/api/fs/rescan", "application/json", nil)
	if err != nil {
		t.Fatal(err)
	}
	_ = r2.Body.Close()
	if r2.StatusCode != http.StatusConflict {
		t.Fatalf("second rescan = %d, want 409", r2.StatusCode)
	}

	// Children
	ch, err := http.Get(srv.URL + "/api/fs/children?path=/")
	if err != nil {
		t.Fatal(err)
	}
	defer ch.Body.Close()
	var body struct {
		Children []scanner.Node `json:"children"`
	}
	if err := json.NewDecoder(ch.Body).Decode(&body); err != nil {
		t.Fatal(err)
	}
	if len(body.Children) != 1 || body.Children[0].Name != "a.txt" {
		t.Fatalf("unexpected children: %+v", body.Children)
	}
}
