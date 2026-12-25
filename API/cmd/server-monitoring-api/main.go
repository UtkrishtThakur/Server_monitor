package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"golang.org/x/term"

	"server-monitoring/api/internal/auth"
	"server-monitoring/api/internal/prom"
	"server-monitoring/api/internal/server"
)

const (
	version              = "0.1.0"
	defaultListenAddr    = "127.0.0.1:8081"
	defaultPrometheusURL = "http://127.0.0.1:9090"
	defaultFSMapperURL   = "http://fs-mapper:9258"
	defaultAuthFile      = "/etc/server-monitoring/auth.json"
	defaultSessionTTL    = 24 * time.Hour
)

func main() {
	envFSMapper := os.Getenv("FS_MAPPER_URL")
	if envFSMapper == "" {
		envFSMapper = defaultFSMapperURL
	}
	showVersion := flag.Bool("version", false, "Print version and exit")
	setPassword := flag.Bool("set-password", false, "Set or update the admin password in --auth-file and exit")
	listenAddr := flag.String("listen", defaultListenAddr, "HTTP listen address for the control plane API")
	promURL := flag.String("prometheus-url", defaultPrometheusURL, "Base URL of the local Prometheus server")
	fsMapperURL := flag.String("fs-mapper-url", envFSMapper, "Base URL of the internal fs-mapper service")
	authFile := flag.String("auth-file", defaultAuthFile, "Path to auth.json storing password hash and session secret")
	secureCookie := flag.Bool("secure-cookie", false, "Set Secure flag on session cookies (enable behind HTTPS)")
	sessionTTL := flag.Duration("session-ttl", defaultSessionTTL, "Session cookie lifetime")
	flag.Parse()

	if *showVersion {
		fmt.Printf("server-monitoring-api v%s\n", version)
		return
	}

	logger := log.New(os.Stderr, "server-monitoring-api: ", log.LstdFlags)

	if *setPassword {
		pw, err := readPassword()
		if err != nil {
			logger.Fatalf("read password: %v", err)
		}
		if err := auth.SavePassword(*authFile, pw); err != nil {
			logger.Fatalf("save auth config: %v", err)
		}
		fmt.Printf("Admin password saved to %s (mode 0600)\n", *authFile)
		return
	}

	cfg, err := auth.LoadConfig(*authFile)
	if err != nil {
		logger.Fatalf("load auth config: %v (run with --set-password first)", err)
	}
	authMgr, err := auth.NewManager(cfg, *sessionTTL, *secureCookie)
	if err != nil {
		logger.Fatalf("initialize auth manager: %v", err)
	}

	promClient := prom.NewClient(*promURL, &http.Client{Timeout: 5 * time.Second})
	apiServer := server.New(authMgr, promClient, *fsMapperURL)
	httpSrv := server.NewHTTPServer(*listenAddr, apiServer.Handler())

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	errCh := make(chan error, 1)
	go func() {
		logger.Printf("listening on http://%s (prometheus=%s, secure-cookie=%v)", *listenAddr, *promURL, *secureCookie)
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
	if err := httpSrv.Shutdown(shutdownCtx); err != nil {
		logger.Printf("http shutdown error: %v", err)
	}
}

func readPassword() (string, error) {
	fd := int(os.Stdin.Fd())
	if term.IsTerminal(fd) {
		fmt.Fprint(os.Stderr, "Enter new admin password: ")
		raw, err := term.ReadPassword(fd)
		fmt.Fprintln(os.Stderr)
		if err != nil {
			return "", err
		}
		return strings.TrimSpace(string(raw)), nil
	}
	reader := bufio.NewReader(os.Stdin)
	line, err := reader.ReadString('\n')
	if err != nil && line == "" {
		return "", err
	}
	return strings.TrimSpace(line), nil
}
