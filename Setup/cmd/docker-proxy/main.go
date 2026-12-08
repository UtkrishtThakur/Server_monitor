package main

import (
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"time"

	"server-monitoring/setup/proxy"
)

func main() {
	listenAddr := flag.String("listen", ":2375", "Listen address on internal network")
	socketPath := flag.String("socket", "/var/run/docker.sock", "Path to Docker Unix socket")
	healthcheck := flag.Bool("healthcheck", false, "Probe local /healthz endpoint and exit 0 if healthy")
	flag.Parse()

	if *healthcheck {
		client := &http.Client{Timeout: 2 * time.Second}
		resp, err := client.Get("http://127.0.0.1:2375/healthz")
		if err != nil {
			fmt.Fprintf(os.Stderr, "healthcheck failed: %v\n", err)
			os.Exit(1)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			fmt.Fprintf(os.Stderr, "healthcheck returned HTTP %d\n", resp.StatusCode)
			os.Exit(1)
		}
		return
	}

	if _, err := os.Stat(*socketPath); err != nil {
		log.Fatalf("docker socket %s unavailable: %v", *socketPath, err)
	}

	srv := &http.Server{
		Addr:              *listenAddr,
		Handler:           proxy.NewDockerReadOnlyProxy(*socketPath, nil),
		ReadHeaderTimeout: 5 * time.Second,
	}

	log.Printf("restricted docker read-only proxy listening on %s (socket=%s)", *listenAddr, *socketPath)
	if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		log.Fatalf("proxy server failed: %v", err)
	}
}
