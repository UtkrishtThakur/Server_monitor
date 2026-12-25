// Package server exposes the internal HTTP API for FS_Mapper.
package server

import (
	"encoding/json"
	"net/http"
	"strconv"
	"time"

	"server-monitoring/fs-mapper/internal/store"
)

// Server serves FS_Mapper summary, tree, children, and rescan endpoints.
type Server struct {
	store         *store.Store
	triggerRescan func() bool // returns false if a scan is already running
	mux           *http.ServeMux
}

// New constructs a Server backed by st and triggerRescan.
func New(st *store.Store, triggerRescan func() bool) *Server {
	s := &Server{
		store:         st,
		triggerRescan: triggerRescan,
		mux:           http.NewServeMux(),
	}
	s.routes()
	return s
}

// Handler returns the root HTTP handler.
func (s *Server) Handler() http.Handler {
	return s.mux
}

// NewHTTPServer builds an *http.Server with safe timeouts.
func NewHTTPServer(addr string, handler http.Handler) *http.Server {
	return &http.Server{
		Addr:              addr,
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
}

func (s *Server) routes() {
	s.mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
	})
	s.mux.HandleFunc("GET /api/fs/summary", s.handleSummary)
	s.mux.HandleFunc("GET /api/fs/tree", s.handleTree)
	s.mux.HandleFunc("GET /api/fs/children", s.handleChildren)
	s.mux.HandleFunc("POST /api/fs/rescan", s.handleRescan)
}

func (s *Server) handleSummary(w http.ResponseWriter, _ *http.Request) {
	sum := s.store.Summary()
	if sum == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "initial scan in progress"})
		return
	}
	writeJSON(w, http.StatusOK, sum)
}

func (s *Server) handleTree(w http.ResponseWriter, r *http.Request) {
	cleaned, err := store.CleanPath(r.URL.Query().Get("path"))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	depth := 3
	if dStr := r.URL.Query().Get("depth"); dStr != "" {
		if d, err := strconv.Atoi(dStr); err == nil {
			depth = d
		}
	}
	if depth < 1 {
		depth = 1
	}
	if depth > 4 {
		depth = 4
	}
	node, ok := s.store.Tree(cleaned, depth)
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "path not found in snapshot"})
		return
	}
	writeJSON(w, http.StatusOK, node)
}

func (s *Server) handleChildren(w http.ResponseWriter, r *http.Request) {
	cleaned, err := store.CleanPath(r.URL.Query().Get("path"))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	children, ok := s.store.Children(cleaned)
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "path not found in snapshot"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"path":     cleaned,
		"children": children,
	})
}

func (s *Server) handleRescan(w http.ResponseWriter, _ *http.Request) {
	if s.triggerRescan == nil || !s.triggerRescan() {
		writeJSON(w, http.StatusConflict, map[string]string{"error": "scan already in progress"})
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]string{"status": "scan started"})
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}
