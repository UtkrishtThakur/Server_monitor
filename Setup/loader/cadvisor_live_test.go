package loader

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"server-monitoring/setup/detector"
)

// TestLiveDockerProxyAndCadvisorIntegration verifies the full restricted pipeline:
//
//	Docker daemon -> Restricted Docker API Proxy -> cAdvisor -> /metrics
//
// It uses uniquely-named disposable resources only and never modifies pre-existing
// containers, networks, volumes, or host configuration.
//
// Run explicitly on a Docker-enabled Linux host with:
//
//	SM_LIVE_DOCKER_TEST=1 go test -v ./loader -run TestLiveDockerProxyAndCadvisorIntegration
func TestLiveDockerProxyAndCadvisorIntegration(t *testing.T) {
	if os.Getenv("SM_LIVE_DOCKER_TEST") != "1" {
		t.Skip("NOT RUN: set SM_LIVE_DOCKER_TEST=1 on a Docker-enabled Linux host to run live proxy+cAdvisor integration test")
	}

	dockerBin, err := exec.LookPath("docker")
	if err != nil {
		t.Skip("NOT RUN: docker CLI not available in this environment")
	}
	sysInfo, err := detector.Detect()
	if err != nil {
		t.Fatalf("detector.Detect failed: %v", err)
	}
	if !sysInfo.Containers.DockerDaemonRunning {
		t.Skip("NOT RUN: Docker daemon is not running")
	}
	if !sysInfo.Containers.DockerSocket.Accessible {
		t.Skipf("NOT RUN: Docker socket not safely accessible (%s)", sysInfo.Containers.DockerSocket.Reason)
	}

	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	netName := "sm-live-test-net-" + suffix
	workloadName := "sm-live-test-workload-" + suffix
	proxyName := "sm-live-test-proxy-" + suffix
	cadName := "sm-live-test-cadvisor-" + suffix

	proxyBin := os.Getenv("SM_DOCKER_PROXY_BIN")
	if proxyBin == "" {
		proxyBin = "../bin/docker-proxy"
	}
	if _, err := os.Stat(proxyBin); err != nil {
		t.Fatalf("docker-proxy binary not found at %s (build via ./build.sh first)", proxyBin)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	// Cleanup ONLY resources created by this test.
	defer func() {
		cleanCtx, cleanCancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cleanCancel()
		_ = exec.CommandContext(cleanCtx, dockerBin, "rm", "-f", cadName).Run()
		_ = exec.CommandContext(cleanCtx, dockerBin, "rm", "-f", proxyName).Run()
		_ = exec.CommandContext(cleanCtx, dockerBin, "rm", "-f", workloadName).Run()
		_ = exec.CommandContext(cleanCtx, dockerBin, "network", "rm", netName).Run()
	}()

	run := func(args ...string) string {
		t.Helper()
		cmd := exec.CommandContext(ctx, dockerBin, args...)
		out, cmdErr := cmd.CombinedOutput()
		if cmdErr != nil {
			t.Fatalf("docker %v failed: %v\n%s", args, cmdErr, string(out))
		}
		return string(out)
	}

	// 1. Create isolated internal network.
	run("network", "create", "--internal", netName)

	// 2. Start disposable workload with a sentinel env var to verify redaction.
	run("run", "-d", "--name", workloadName,
		"-e", "SM_TEST_SECRET=do-not-expose",
		"--label", "sm.live.test=true",
		"alpine:3.20", "sleep", "120")

	// 3. Start restricted Docker API proxy with detected socket identity.
	sock := sysInfo.Containers.DockerSocket.Path
	if sock == "" {
		sock = "/var/run/docker.sock"
	}
	proxyArgs := []string{
		"run", "-d", "--name", proxyName,
		"--network", netName,
		"--cap-drop", "ALL",
		"--security-opt", "no-new-privileges:true",
		"--read-only",
		"--cpus", "0.1",
		"--memory", "64m",
		"-v", sock + ":/var/run/docker.sock:ro",
		"-v", proxyBin + ":/usr/local/bin/docker-proxy:ro",
	}
	if sysInfo.Containers.DockerSocket.PlannedContainerID != "" {
		proxyArgs = append(proxyArgs, "--user", sysInfo.Containers.DockerSocket.PlannedContainerID)
	}
	proxyArgs = append(proxyArgs, DockerProxyImageRef,
		"/usr/local/bin/docker-proxy", "--listen=:2375", "--socket=/var/run/docker.sock")
	run(proxyArgs...)

	// 4. Verify Distroless container stays running, has no /bin/sh, and direct docker exec --healthcheck succeeds.
	var ready bool
	for i := 0; i < 15; i++ {
		stateOut := strings.TrimSpace(run("inspect", "-f", "{{.State.Status}}", proxyName))
		if stateOut != "running" {
			t.Fatalf("proxy container entered unexpected state %q", stateOut)
		}
		if err := exec.CommandContext(ctx, dockerBin, "exec", proxyName, "/usr/local/bin/docker-proxy", "--healthcheck").Run(); err == nil {
			ready = true
			break
		}
		time.Sleep(1 * time.Second)
	}
	if !ready {
		t.Fatalf("proxy did not become ready via direct docker exec --healthcheck")
	}
	if err := exec.CommandContext(ctx, dockerBin, "exec", proxyName, "/bin/sh", "-c", "exit 0").Run(); err == nil {
		t.Fatalf("expected /bin/sh to be absent inside Distroless proxy container")
	}

	// 5. Start cAdvisor restricted (no direct Docker socket mount, no --privileged).
	cadArgs := []string{
		"run", "-d", "--name", cadName,
		"--network", netName,
		"--cap-drop", "ALL",
		"--security-opt", "no-new-privileges:true",
		"--read-only",
		"--tmpfs", "/tmp:rw,noexec,nosuid,size=64m",
		"-p", "127.0.0.1:18089:8080",
		"-v", "/:/rootfs:ro",
		"-v", "/sys:/sys:ro",
		"-v", "/var/lib/docker/:/var/lib/docker:ro",
		Versions.Cadvisor.ImageRef,
		"--docker=tcp://" + proxyName + ":2375",
		"--docker_only=true",
		"--housekeeping_interval=10s",
	}
	run(cadArgs...)

	// 6. Poll cAdvisor /metrics endpoint and verify test container appears without leaking secret.
	client := &http.Client{Timeout: 5 * time.Second}
	var bodyStr string
	deadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) {
		resp, reqErr := client.Get("http://127.0.0.1:18089/metrics")
		if reqErr == nil && resp.StatusCode == http.StatusOK {
			b, _ := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			bodyStr = string(b)
			if strings.Contains(bodyStr, "container_cpu_usage_seconds_total") {
				break
			}
		}
		time.Sleep(1 * time.Second)
	}
	if !strings.Contains(bodyStr, "container_cpu_usage_seconds_total") {
		t.Fatalf("cAdvisor did not expose expected container metrics")
	}
	if strings.Contains(bodyStr, "do-not-expose") {
		t.Fatalf("sensitive env var leaked into cAdvisor metrics")
	}
}
