package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"server-monitoring/fs-mapper/internal/scanner"
	"server-monitoring/fs-mapper/internal/server"
	"server-monitoring/fs-mapper/internal/store"
)

const version = "0.1.0"

func envOrDefault(key, def string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return def
}

func main() {
	showVersion := flag.Bool("version", false, "Print version and exit")
	listenAddr := flag.String("listen", envOrDefault("FS_MAP_LISTEN", ":9258"), "HTTP listen address")
	rootDir := flag.String("root", envOrDefault("FS_MAP_ROOT", "/hostfs"), "Filesystem root to scan")
	dataDir := flag.String("data-dir", envOrDefault("FS_MAP_DATA_DIR", "/data/fs-map"), "Directory for atomic snapshot JSON files")
	intervalStr := flag.String("interval", envOrDefault("SCAN_INTERVAL", "24h"), "Background rescan interval")
	excludesStr := flag.String("excludes", envOrDefault("FS_MAP_EXCLUDES", strings.Join(scanner.DefaultExcludes, ",")), "Comma-separated exclude paths")
	flag.Parse()

	if *showVersion {
		fmt.Printf("fs-mapper v%s\n", version)
		return
	}

	logger := log.New(os.Stderr, "fs-mapper: ", log.LstdFlags)

	interval, err := time.ParseDuration(*intervalStr)
	if err != nil || interval <= 0 {
		logger.Fatalf("invalid interval %q", *intervalStr)
	}

	excludes := strings.Split(*excludesStr, ",")
	st := store.New(*dataDir)
	if err := st.Load(); err == nil {
		if snap := st.Snapshot(); snap != nil {
			// Refresh partitions on startup so stale bind-mount entries from older
			// snapshots are replaced immediately without waiting for the 24h tick.
			snap.Summary.Partitions = scanner.DetectPartitions(*rootDir)
			_ = st.Save(snap)
			logger.Printf("loaded existing snapshot (%d dirs, %d files, %d partitions)",
				snap.Summary.TotalDirs, snap.Summary.TotalFiles, len(snap.Summary.Partitions))
		}
	}

	var scanning atomic.Bool
	runScan := func(ctx context.Context) bool {
		if !scanning.CompareAndSwap(false, true) {
			return false
		}
		go func() {
			defer scanning.Store(false)
			prev := st.Snapshot()
			logger.Printf("starting scan of %s", *rootDir)
			snap, scanErr := scanner.Scan(ctx, scanner.Config{
				Root:     *rootDir,
				Excludes: excludes,
			}, prev)
			if scanErr != nil {
				logger.Printf("scan failed: %v", scanErr)
				return
			}
			if saveErr := st.Save(snap); saveErr != nil {
				logger.Printf("save snapshot failed: %v", saveErr)
				return
			}
			logger.Printf("scan complete in %dms (%d dirs, %d files, added=%d, removed=%d)",
				snap.Summary.DurationMs, snap.Summary.TotalDirs, snap.Summary.TotalFiles,
				snap.Summary.LastDiff.AddedCount, snap.Summary.LastDiff.RemovedCount)
		}()
		return true
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	// Trigger initial scan on startup if missing or stale.
	if sum := st.Summary(); sum == nil || time.Since(time.Unix(sum.GeneratedAt, 0)) >= interval {
		runScan(ctx)
	}

	// 24h background daemon loop.
	go func() {
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				runScan(ctx)
			}
		}
	}()

	srv := server.New(st, func() bool {
		return runScan(ctx)
	})
	httpSrv := server.NewHTTPServer(*listenAddr, srv.Handler())

	errCh := make(chan error, 1)
	go func() {
		logger.Printf("listening on %s (root=%s, data-dir=%s, interval=%s)", *listenAddr, *rootDir, *dataDir, interval)
		if err := httpSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
		close(errCh)
	}()

	select {
	case <-ctx.Done():
		logger.Printf("shutting down...")
	case err := <-errCh:
		if err != nil {
			logger.Fatalf("http server error: %v", err)
		}
	}

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = httpSrv.Shutdown(shutdownCtx)
}
