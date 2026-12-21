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
	"syscall"
	"time"

	"server-monitoring/port-viewer/internal/discovery"
	"server-monitoring/port-viewer/internal/exporter"
	"server-monitoring/port-viewer/internal/process"
)

const (
	version            = "0.1.0"
	defaultListenAddr  = "127.0.0.1:9257"
	defaultInterval    = 2 * time.Second
	defaultScanTimeout = 10 * time.Second
	defaultProcRoot    = "/proc"
)

func main() {
	showVersion := flag.Bool("version", false, "Print version and exit")
	listenAddr := flag.String("listen", defaultListenAddr, "HTTP listen address for /metrics and /healthz")
	interval := flag.Duration("interval", defaultInterval, "Port discovery scan interval")
	scanTimeout := flag.Duration("scan-timeout", defaultScanTimeout, "Maximum duration allowed for a single scan")
	procRoot := flag.String("proc-root", defaultProcRoot, "Path to the proc filesystem root")
	flag.Parse()

	if *showVersion {
		fmt.Printf("port-viewer v%s\n", version)
		return
	}

	logger := log.New(os.Stderr, "port-viewer: ", log.LstdFlags)

	if *listenAddr == "" {
		logger.Fatal("--listen must not be empty")
	}
	if *interval <= 0 {
		logger.Fatal("--interval must be greater than zero")
	}
	if *scanTimeout <= 0 {
		logger.Fatal("--scan-timeout must be greater than zero")
	}
	if *procRoot == "" {
		logger.Fatal("--proc-root must not be empty")
	}

	exp := exporter.New(exporter.Config{
		ScanInterval: *interval,
		ScanTimeout:  *scanTimeout,
		Logger:       logger,
		ScanFunc: func(ctx context.Context) ([]process.AttributedSocket, error) {
			sockets, err := discovery.Discover(ctx, *procRoot)
			if err != nil {
				return nil, err
			}
			return process.Attribute(ctx, *procRoot, sockets)
		},
	})

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	scanDone := make(chan struct{})
	go func() {
		defer close(scanDone)
		exp.Run(ctx)
	}()

	srv := exporter.NewServer(*listenAddr, exp.Handler())
	errCh := make(chan error, 1)
	go func() {
		logger.Printf("listening on http://%s (interval=%s, proc-root=%s)", *listenAddr, *interval, *procRoot)
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
		close(errCh)
	}()

	select {
	case <-ctx.Done():
		logger.Printf("shutting down...")
	case err := <-errCh:
		if err != nil {
			logger.Printf("http server error: %v", err)
			stop()
			<-scanDone
			os.Exit(1)
		}
	}

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := srv.Shutdown(shutdownCtx); err != nil {
		logger.Printf("http shutdown error: %v", err)
	}
	<-scanDone
}
