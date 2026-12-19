package loader

import (
	"archive/tar"
	"bufio"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math/rand"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"server-monitoring/setup/logging"
)

const RootOwner = "root"

// Paths defines host directories used by the monitoring installation.
type Paths struct {
	AppDir     string
	ConfigDir  string
	DataDir    string
	LogDir     string
	SystemdDir string
}

// DefaultPaths returns the standard host installation locations.
func DefaultPaths() Paths {
	return Paths{
		AppDir:     "/opt/server-monitoring",
		ConfigDir:  "/etc/server-monitoring",
		DataDir:    "/var/lib/server-monitoring",
		LogDir:     "/var/log/server-monitoring",
		SystemdDir: "/etc/systemd/system",
	}
}

// BinDir returns the directory where component binaries are installed.
func (p Paths) BinDir() string {
	return filepath.Join(p.AppDir, "bin")
}

// InstallOptions controls loader installation behavior.
type InstallOptions struct {
	Paths              Paths
	AllowConfigBackup  bool
	CadvisorProfile    CadvisorProfile
	Ports              PortConfig
	HTTPClient         *http.Client
	SkipServiceControl bool
}

// DefaultInstallOptions returns standard production installation options.
func DefaultInstallOptions() InstallOptions {
	return InstallOptions{
		Paths:             DefaultPaths(),
		AllowConfigBackup: false,
		Ports:             DefaultPortConfig(),
		HTTPClient: &http.Client{
			Timeout: 5 * time.Minute,
		},
	}
}

// ComponentStatus summarizes the outcome of installing and verifying a component.
type ComponentStatus struct {
	Name          string
	Version       string
	BinaryPath    string
	ConfigPath    string
	ServiceName   string
	Endpoint      string
	AlreadyExists bool
	Verified      bool
}

// DirectorySpec describes a host directory along with its ownership and permissions.
type DirectorySpec struct {
	Path  string
	Owner string
	Group string
	Mode  os.FileMode
}

// PlannedDirectories returns the ordered directory specifications with least-privilege ownership.
func PlannedDirectories(paths Paths, includeNodeExporter, includeCadvisor, includeProcessExporter, includePrometheus bool) []DirectorySpec {
	specs := []DirectorySpec{
		{Path: paths.AppDir, Owner: RootOwner, Group: RootOwner, Mode: 0o755},
		{Path: paths.BinDir(), Owner: RootOwner, Group: RootOwner, Mode: 0o755},
		{Path: paths.ConfigDir, Owner: RootOwner, Group: RootOwner, Mode: 0o755},
	}
	if includeNodeExporter {
		specs = append(specs, DirectorySpec{
			Path:  filepath.Join(paths.ConfigDir, "node_exporter"),
			Owner: RootOwner,
			Group: RootOwner,
			Mode:  0o755,
		})
	}
	if includeProcessExporter {
		specs = append(specs, DirectorySpec{
			Path:  filepath.Join(paths.ConfigDir, "process_exporter"),
			Owner: RootOwner,
			Group: RootOwner,
			Mode:  0o755,
		})
	}
	if includePrometheus {
		specs = append(specs, DirectorySpec{
			Path:  filepath.Join(paths.ConfigDir, "prometheus"),
			Owner: RootOwner,
			Group: RootOwner,
			Mode:  0o755,
		})
	}
	specs = append(specs, DirectorySpec{
		Path:  paths.DataDir,
		Owner: RootOwner,
		Group: RootOwner,
		Mode:  0o755,
	})
	if includePrometheus {
		specs = append(specs, DirectorySpec{
			Path:  filepath.Join(paths.DataDir, "prometheus"),
			Owner: Versions.Prometheus.ServiceAccount,
			Group: Versions.Prometheus.ServiceAccount,
			Mode:  0o750,
		})
	}
	specs = append(specs, DirectorySpec{
		Path:  paths.LogDir,
		Owner: RootOwner,
		Group: RootOwner,
		Mode:  0o750,
	})
	return specs
}

// EnsureDirectorySpecs creates each directory and applies its configured mode and ownership.
func EnsureDirectorySpecs(specs []DirectorySpec, applyOwnership bool, logger *logging.Logger) error {
	for _, spec := range specs {
		if err := os.MkdirAll(spec.Path, spec.Mode); err != nil {
			return fmt.Errorf("create directory %q: %w", spec.Path, err)
		}
		if err := os.Chmod(spec.Path, spec.Mode); err != nil {
			return fmt.Errorf("set permissions %04o on %q: %w", spec.Mode, spec.Path, err)
		}
		if applyOwnership && spec.Owner != "" {
			if err := EnsureOwnership(spec.Path, spec.Owner, false, logger); err != nil {
				return err
			}
		}
		if logger != nil {
			logger.WithComponent("loader").Info("Directory ready: %s (owner=%s:%s, mode=%04o)", spec.Path, spec.Owner, spec.Group, spec.Mode)
		}
	}
	return nil
}

// EnsureBaseDirectories creates the standard monitoring directories with planned permissions.
func EnsureBaseDirectories(paths Paths, logger *logging.Logger) error {
	return EnsureDirectorySpecs(PlannedDirectories(paths, true, true, true, true), false, logger)
}

// MapUpstreamArch maps detected host architecture to upstream Prometheus/Node Exporter release arch candidates.
func MapUpstreamArch(detectedArch string) ([]string, error) {
	switch strings.ToLower(strings.TrimSpace(detectedArch)) {
	case "amd64":
		return []string{"amd64"}, nil
	case "arm64":
		return []string{"arm64"}, nil
	case "armv7":
		return []string{"armv7"}, nil
	case "armv6":
		return []string{"armv6"}, nil
	case "386":
		return []string{"386", "i386"}, nil
	default:
		return nil, fmt.Errorf("unsupported architecture %q for upstream Prometheus/Node Exporter releases", detectedArch)
	}
}

// RetryPolicy controls bounded exponential backoff for idempotent HTTP GET requests.
type RetryPolicy struct {
	MaxAttempts    int
	BaseDelay      time.Duration
	MaxDelay       time.Duration
	MaxRetryAfter  time.Duration
	JitterFraction float64
}

// DefaultRetryPolicy returns a conservative bounded retry policy.
func DefaultRetryPolicy() RetryPolicy {
	return RetryPolicy{
		MaxAttempts:    3,
		BaseDelay:      500 * time.Millisecond,
		MaxDelay:       8 * time.Second,
		MaxRetryAfter:  15 * time.Second,
		JitterFraction: 0.2,
	}
}

func (p RetryPolicy) normalized() RetryPolicy {
	def := DefaultRetryPolicy()
	if p.MaxAttempts <= 0 {
		p.MaxAttempts = def.MaxAttempts
	}
	if p.BaseDelay <= 0 {
		p.BaseDelay = def.BaseDelay
	}
	if p.MaxDelay <= 0 {
		p.MaxDelay = def.MaxDelay
	}
	if p.MaxRetryAfter <= 0 {
		p.MaxRetryAfter = def.MaxRetryAfter
	}
	if p.JitterFraction < 0 || p.JitterFraction > 1 {
		p.JitterFraction = def.JitterFraction
	}
	return p
}

func isTransientStatus(code int) bool {
	switch code {
	case http.StatusTooManyRequests,
		http.StatusInternalServerError,
		http.StatusBadGateway,
		http.StatusServiceUnavailable,
		http.StatusGatewayTimeout:
		return true
	default:
		return false
	}
}

func isTransientNetErr(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, context.Canceled) {
		return false
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	var netErr net.Error
	if errors.As(err, &netErr) {
		if netErr.Timeout() {
			return true
		}
	}
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return true
	}
	msg := strings.ToLower(err.Error())
	for _, needle := range []string{"connection reset", "connection refused", "temporary failure", "broken pipe", "timeout", "no such host"} {
		if strings.Contains(msg, needle) {
			return true
		}
	}
	return false
}

func parseRetryAfter(val string, maxWait time.Duration) (time.Duration, bool) {
	val = strings.TrimSpace(val)
	if val == "" {
		return 0, false
	}
	if secs, err := strconv.Atoi(val); err == nil && secs >= 0 {
		d := time.Duration(secs) * time.Second
		if d > maxWait {
			d = maxWait
		}
		return d, true
	}
	if t, err := http.ParseTime(val); err == nil {
		d := time.Until(t)
		if d < 0 {
			d = 0
		}
		if d > maxWait {
			d = maxWait
		}
		return d, true
	}
	return 0, false
}

func computeBackoffDelay(attempt int, p RetryPolicy) time.Duration {
	delay := p.BaseDelay
	for i := 1; i < attempt; i++ {
		if delay >= p.MaxDelay/2 {
			delay = p.MaxDelay
			break
		}
		delay *= 2
	}
	if delay > p.MaxDelay {
		delay = p.MaxDelay
	}
	if p.JitterFraction > 0 && delay > 0 {
		jitterRange := int64(float64(delay) * p.JitterFraction)
		if jitterRange > 0 {
			delta := rand.Int63n(jitterRange*2+1) - jitterRange
			delay += time.Duration(delta)
			if delay < 0 {
				delay = 0
			}
		}
	}
	return delay
}

func redactURLForLog(rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil {
		return "<invalid-url>"
	}
	if u.User != nil {
		u.User = url.User("REDACTED")
	}
	q := u.Query()
	for k := range q {
		lk := strings.ToLower(k)
		if strings.Contains(lk, "token") || strings.Contains(lk, "key") || strings.Contains(lk, "sig") || strings.Contains(lk, "secret") || strings.Contains(lk, "auth") {
			q.Set(k, "REDACTED")
		}
	}
	u.RawQuery = q.Encode()
	return u.String()
}

// HTTPGetWithRetry performs an idempotent HTTP GET request with bounded exponential backoff
// for transient network and HTTP errors. Permanent 4xx errors are never retried.
func HTTPGetWithRetry(ctx context.Context, client *http.Client, rawURL string, policy RetryPolicy, logger *logging.Logger) (*http.Response, error) {
	if client == nil {
		client = http.DefaultClient
	}
	p := policy.normalized()
	safeURL := redactURLForLog(rawURL)
	var lastErr error

	for attempt := 1; attempt <= p.MaxAttempts; attempt++ {
		if err := ctx.Err(); err != nil {
			return nil, fmt.Errorf("request cancelled before attempt %d for %s: %w", attempt, safeURL, err)
		}

		req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
		if err != nil {
			return nil, fmt.Errorf("build GET request for %s: %w", safeURL, err)
		}

		resp, err := client.Do(req)
		if err == nil && resp.StatusCode == http.StatusOK {
			if attempt > 1 && logger != nil {
				logger.Info("HTTP GET succeeded on attempt %d/%d: %s", attempt, p.MaxAttempts, safeURL)
			}
			return resp, nil
		}

		var wait time.Duration
		retryable := false
		if err != nil {
			lastErr = fmt.Errorf("HTTP GET %s (attempt %d/%d): %w", safeURL, attempt, p.MaxAttempts, err)
			retryable = isTransientNetErr(err)
		} else {
			code := resp.StatusCode
			retryAfterHeader := resp.Header.Get("Retry-After")
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
			_ = resp.Body.Close()
			lastErr = fmt.Errorf("HTTP GET %s failed (attempt %d/%d): HTTP %d", safeURL, attempt, p.MaxAttempts, code)
			retryable = isTransientStatus(code)
			if retryable && code == http.StatusTooManyRequests {
				if ra, ok := parseRetryAfter(retryAfterHeader, p.MaxRetryAfter); ok {
					wait = ra
				}
			}
		}

		if !retryable || attempt == p.MaxAttempts {
			if logger != nil && attempt > 1 {
				logger.Warn("HTTP GET failed permanently after %d/%d attempts: %v", attempt, p.MaxAttempts, lastErr)
			}
			return nil, lastErr
		}

		if wait == 0 {
			wait = computeBackoffDelay(attempt, p)
		}
		if logger != nil {
			logger.Warn("Transient download failure (%v); retrying in %s", lastErr, wait.Round(time.Millisecond))
		}
		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil, fmt.Errorf("request cancelled while backing off for %s: %w", safeURL, ctx.Err())
		case <-timer.C:
		}
	}
	return nil, lastErr
}

// FetchChecksums downloads and parses an upstream sha256sums.txt file with bounded retries.
func FetchChecksums(ctx context.Context, client *http.Client, url string) (map[string]string, error) {
	return FetchChecksumsWithPolicy(ctx, client, url, DefaultRetryPolicy(), nil)
}

// FetchChecksumsWithPolicy downloads and parses an upstream sha256sums.txt using the given retry policy.
func FetchChecksumsWithPolicy(ctx context.Context, client *http.Client, url string, policy RetryPolicy, logger *logging.Logger) (map[string]string, error) {
	resp, err := HTTPGetWithRetry(ctx, client, url, policy, logger)
	if err != nil {
		return nil, fmt.Errorf("download checksums from %s: %w", redactURLForLog(url), err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 2*1024*1024))
	if err != nil {
		return nil, fmt.Errorf("read checksums body: %w", err)
	}
	return ParseSHA256Sums(string(body))
}

// ParseSHA256Sums parses a standard sha256sums.txt into filename -> lowercase hex digest.
func ParseSHA256Sums(content string) (map[string]string, error) {
	sums := make(map[string]string)
	scanner := bufio.NewScanner(strings.NewReader(content))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		hash := strings.ToLower(fields[0])
		if len(hash) != 64 {
			continue
		}
		if _, err := hex.DecodeString(hash); err != nil {
			continue
		}
		name := strings.TrimPrefix(fields[1], "*")
		name = filepath.Base(name)
		sums[name] = hash
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("scan checksums: %w", err)
	}
	if len(sums) == 0 {
		return nil, errors.New("no valid SHA256 entries found in checksum file")
	}
	return sums, nil
}

// DownloadFile downloads url to destPath atomically with bounded retries and logs progress.
func DownloadFile(ctx context.Context, client *http.Client, url, destPath string, logger *logging.Logger) error {
	return DownloadFileWithPolicy(ctx, client, url, destPath, DefaultRetryPolicy(), logger)
}

// DownloadFileWithPolicy downloads url to destPath atomically using the given retry policy.
func DownloadFileWithPolicy(ctx context.Context, client *http.Client, url, destPath string, policy RetryPolicy, logger *logging.Logger) error {
	if logger != nil {
		logger.Info("Downloading %s", redactURLForLog(url))
	}

	resp, err := HTTPGetWithRetry(ctx, client, url, policy, logger)
	if err != nil {
		return fmt.Errorf("download %s: %w", redactURLForLog(url), err)
	}
	defer resp.Body.Close()

	tmpPath := destPath + ".part"
	f, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
	if err != nil {
		return fmt.Errorf("create temp download file %q: %w", tmpPath, err)
	}
	cleanup := true
	defer func() {
		_ = f.Close()
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	total := resp.ContentLength
	var downloaded int64
	lastLoggedPct := -10
	buf := make([]byte, 64*1024)

	for {
		n, readErr := resp.Body.Read(buf)
		if n > 0 {
			if _, writeErr := f.Write(buf[:n]); writeErr != nil {
				return fmt.Errorf("write download %q: %w", tmpPath, writeErr)
			}
			downloaded += int64(n)
			if logger != nil && total > 0 {
				pct := int((downloaded * 100) / total)
				if pct >= lastLoggedPct+25 || pct == 100 {
					logger.Info("Download progress for %s: %d%% (%.2f / %.2f MiB)",
						filepath.Base(destPath), pct, float64(downloaded)/(1024*1024), float64(total)/(1024*1024))
					lastLoggedPct = pct
				}
			}
		}
		if readErr == io.EOF {
			break
		}
		if readErr != nil {
			return fmt.Errorf("read download stream %s: %w", url, readErr)
		}
	}

	if err := f.Close(); err != nil {
		return fmt.Errorf("close download file %q: %w", tmpPath, err)
	}
	if err := os.Rename(tmpPath, destPath); err != nil {
		return fmt.Errorf("finalize download %q: %w", destPath, err)
	}
	cleanup = false

	if logger != nil {
		logger.Info("Download complete: %s (%.2f MiB)", filepath.Base(destPath), float64(downloaded)/(1024*1024))
	}
	return nil
}

// VerifyFileSHA256 verifies that filePath matches expectedHex.
func VerifyFileSHA256(filePath, expectedHex string) (string, error) {
	f, err := os.Open(filePath)
	if err != nil {
		return "", fmt.Errorf("open %q for checksum: %w", filePath, err)
	}
	defer f.Close()

	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", fmt.Errorf("hash %q: %w", filePath, err)
	}
	actual := hex.EncodeToString(h.Sum(nil))
	expected := strings.ToLower(strings.TrimSpace(expectedHex))
	if actual != expected {
		return actual, fmt.Errorf("SHA256 mismatch for %s: got %s, want %s", filepath.Base(filePath), actual, expected)
	}
	return actual, nil
}

// ExtractBinariesFromTarGz extracts named binaries (matched by base filename) from a .tar.gz archive into destDir.
func ExtractBinariesFromTarGz(archivePath, destDir string, binaryNames []string, logger *logging.Logger) error {
	wanted := make(map[string]bool, len(binaryNames))
	extracted := make(map[string]bool, len(binaryNames))
	for _, name := range binaryNames {
		wanted[name] = true
	}

	f, err := os.Open(archivePath)
	if err != nil {
		return fmt.Errorf("open archive %q: %w", archivePath, err)
	}
	defer f.Close()

	gzr, err := gzip.NewReader(f)
	if err != nil {
		return fmt.Errorf("open gzip stream %q: %w", archivePath, err)
	}
	defer gzr.Close()

	tr := tar.NewReader(gzr)
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return fmt.Errorf("read tar entry in %q: %w", archivePath, err)
		}
		if hdr.Typeflag != tar.TypeReg {
			continue
		}
		cleanName := filepath.Clean(hdr.Name)
		if strings.HasPrefix(cleanName, "..") {
			continue
		}
		base := filepath.Base(cleanName)
		if !wanted[base] {
			continue
		}

		destPath := filepath.Join(destDir, base)
		tmpPath := destPath + ".tmp"
		out, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o755)
		if err != nil {
			return fmt.Errorf("create binary temp file %q: %w", tmpPath, err)
		}
		if _, err := io.Copy(out, tr); err != nil {
			_ = out.Close()
			_ = os.Remove(tmpPath)
			return fmt.Errorf("extract %s: %w", base, err)
		}
		if err := out.Close(); err != nil {
			_ = os.Remove(tmpPath)
			return fmt.Errorf("close extracted %s: %w", base, err)
		}
		if err := os.Chmod(tmpPath, 0o755); err != nil {
			_ = os.Remove(tmpPath)
			return fmt.Errorf("chmod %s: %w", tmpPath, err)
		}
		if err := os.Rename(tmpPath, destPath); err != nil {
			_ = os.Remove(tmpPath)
			return fmt.Errorf("install binary %q: %w", destPath, err)
		}
		extracted[base] = true
		if logger != nil {
			logger.Info("Extracted and installed binary: %s", destPath)
		}
	}

	for _, name := range binaryNames {
		if !extracted[name] {
			return fmt.Errorf("binary %q not found inside archive %s", name, filepath.Base(archivePath))
		}
	}
	return nil
}

// IsBinaryVersionInstalled checks whether binPath exists, is executable, and reports expectedVersion.
func IsBinaryVersionInstalled(binPath, expectedVersion string) bool {
	info, err := os.Stat(binPath)
	if err != nil || info.IsDir() || info.Mode()&0o111 == 0 {
		return false
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, binPath, "--version").CombinedOutput()
	if err != nil {
		return false
	}
	return strings.Contains(string(out), expectedVersion)
}

// EnsureSystemUser creates a non-login system user if it does not already exist.
func EnsureSystemUser(username string, logger *logging.Logger) error {
	if _, err := user.Lookup(username); err == nil {
		if logger != nil {
			logger.Debug("System user %q already exists", username)
		}
		return nil
	}

	nologin := "/usr/sbin/nologin"
	if _, err := os.Stat(nologin); err != nil {
		if _, err2 := os.Stat("/sbin/nologin"); err2 == nil {
			nologin = "/sbin/nologin"
		} else {
			nologin = "/bin/false"
		}
	}

	if useraddPath, err := exec.LookPath("useradd"); err == nil {
		cmd := exec.Command(useraddPath, "--system", "--no-create-home", "--shell", nologin, username)
		if out, runErr := cmd.CombinedOutput(); runErr != nil {
			return fmt.Errorf("create system user %q via useradd: %w (%s)", username, runErr, strings.TrimSpace(string(out)))
		}
		if logger != nil {
			logger.Info("Created system user %q", username)
		}
		return nil
	}

	if adduserPath, err := exec.LookPath("adduser"); err == nil {
		cmd := exec.Command(adduserPath, "--system", "--no-create-home", "--shell", nologin, username)
		if out, runErr := cmd.CombinedOutput(); runErr != nil {
			return fmt.Errorf("create system user %q via adduser: %w (%s)", username, runErr, strings.TrimSpace(string(out)))
		}
		if logger != nil {
			logger.Info("Created system user %q", username)
		}
		return nil
	}

	return fmt.Errorf("cannot create system user %q: neither useradd nor adduser found", username)
}

// EnsureOwnership sets UID/GID ownership of targetPath to username.
func EnsureOwnership(targetPath, username string, recursive bool, logger *logging.Logger) error {
	uid, gid := 0, 0
	if username != RootOwner {
		u, err := user.Lookup(username)
		if err != nil {
			return fmt.Errorf("lookup user %q: %w", username, err)
		}
		uid, err = strconv.Atoi(u.Uid)
		if err != nil {
			return fmt.Errorf("parse uid %q: %w", u.Uid, err)
		}
		gid, err = strconv.Atoi(u.Gid)
		if err != nil {
			return fmt.Errorf("parse gid %q: %w", u.Gid, err)
		}
	}

	if !recursive {
		return os.Chown(targetPath, uid, gid)
	}

	err := filepath.WalkDir(targetPath, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		return os.Chown(path, uid, gid)
	})
	if err != nil {
		return fmt.Errorf("set ownership on %q: %w", targetPath, err)
	}
	if logger != nil {
		logger.Debug("Set ownership of %s to %s", targetPath, username)
	}
	return nil
}

// WriteManagedFile writes content to targetPath while preserving existing user files safely.
// If marker is present in an existing differing file (or allowBackup is true), the old file is
// backed up with a timestamp before updating. Otherwise, existing content is preserved and a
// .suggested file is written alongside it.
func WriteManagedFile(targetPath, content, managedMarker string, mode os.FileMode, allowBackup bool, logger *logging.Logger) (written bool, backupPath string, suggestedPath string, err error) {
	if err := os.MkdirAll(filepath.Dir(targetPath), 0o755); err != nil {
		return false, "", "", fmt.Errorf("create parent directory for %q: %w", targetPath, err)
	}

	existing, readErr := os.ReadFile(targetPath)
	if readErr == nil {
		if string(existing) == content {
			if logger != nil {
				logger.Info("Configuration already up-to-date: %s", targetPath)
			}
			return false, "", "", nil
		}

		isManaged := managedMarker != "" && strings.Contains(string(existing), managedMarker)
		if !isManaged && !allowBackup {
			suggestedPath = targetPath + ".suggested"
			if writeErr := os.WriteFile(suggestedPath, []byte(content), mode); writeErr != nil {
				return false, "", "", fmt.Errorf("write suggested config %q: %w", suggestedPath, writeErr)
			}
			if logger != nil {
				logger.Warn("Existing user configuration preserved at %s; wrote suggested config to %s", targetPath, suggestedPath)
			}
			return false, "", suggestedPath, nil
		}

		backupPath = fmt.Sprintf("%s.bak.%s", targetPath, time.Now().Format("20060102-150405"))
		if writeErr := os.WriteFile(backupPath, existing, mode); writeErr != nil {
			return false, "", "", fmt.Errorf("backup existing file %q: %w", targetPath, writeErr)
		}
		if logger != nil {
			logger.Warn("Backed up existing file %s to %s before updating", targetPath, backupPath)
		}
	} else if !os.IsNotExist(readErr) {
		return false, "", "", fmt.Errorf("read existing file %q: %w", targetPath, readErr)
	}

	tmpPath := targetPath + ".tmp"
	if err := os.WriteFile(tmpPath, []byte(content), mode); err != nil {
		return false, backupPath, "", fmt.Errorf("write temp file %q: %w", tmpPath, err)
	}
	if err := os.Rename(tmpPath, targetPath); err != nil {
		_ = os.Remove(tmpPath)
		return false, backupPath, "", fmt.Errorf("install file %q: %w", targetPath, err)
	}
	if logger != nil {
		logger.Info("Wrote configuration file: %s", targetPath)
	}
	return true, backupPath, "", nil
}

// EnableAndStartSystemdService reloads systemd, enables the unit, and starts or restarts it.
func EnableAndStartSystemdService(serviceName string, restart bool, logger *logging.Logger) error {
	if _, err := exec.LookPath("systemctl"); err != nil {
		return fmt.Errorf("systemctl not found in PATH: %w", err)
	}

	if err := runSystemctl(logger, "daemon-reload"); err != nil {
		return err
	}
	if err := runSystemctl(logger, "enable", serviceName); err != nil {
		return err
	}
	action := "start"
	if restart {
		action = "restart"
	}
	if err := runSystemctl(logger, action, serviceName); err != nil {
		return err
	}
	if logger != nil {
		logger.Info("Systemd service %s enabled and started (%s)", serviceName, action)
	}
	return nil
}

// VerifySystemdServiceActive checks that systemctl reports the service as active.
func VerifySystemdServiceActive(serviceName string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "systemctl", "is-active", "--quiet", serviceName)
	if err := cmd.Run(); err != nil {
		statusOut, _ := exec.CommandContext(ctx, "systemctl", "status", "--no-pager", "-n", "15", serviceName).CombinedOutput()
		return fmt.Errorf("systemd service %s is not active: %w\n%s", serviceName, err, strings.TrimSpace(string(statusOut)))
	}
	return nil
}

// VerifyHTTPEndpoint polls a localhost HTTP endpoint until it returns 200 OK containing expectedSubstring.
func VerifyHTTPEndpoint(ctx context.Context, client *http.Client, url, expectedSubstring string, logger *logging.Logger) error {
	deadline := time.Now().Add(15 * time.Second)
	var lastErr error

	for {
		reqCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
		req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, url, nil)
		if err == nil {
			resp, doErr := client.Do(req)
			if doErr != nil {
				lastErr = doErr
			} else {
				body, readErr := io.ReadAll(io.LimitReader(resp.Body, 512*1024))
				_ = resp.Body.Close()
				if readErr != nil {
					lastErr = readErr
				} else if resp.StatusCode != http.StatusOK {
					lastErr = fmt.Errorf("HTTP %d from %s", resp.StatusCode, url)
				} else if expectedSubstring != "" && !strings.Contains(string(body), expectedSubstring) {
					lastErr = fmt.Errorf("endpoint %s response missing expected content %q", url, expectedSubstring)
				} else {
					cancel()
					if logger != nil {
						logger.Info("Verified HTTP endpoint %s (HTTP 200)", url)
					}
					return nil
				}
			}
		} else {
			lastErr = err
		}
		cancel()

		if time.Now().After(deadline) {
			return fmt.Errorf("health verification failed for %s: %w", url, lastErr)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(500 * time.Millisecond):
		}
	}
}

func runSystemctl(logger *logging.Logger, args ...string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	var clog *logging.ComponentLogger
	if logger != nil {
		clog = logger.WithComponent("systemd")
		clog.Info("Executing: systemctl %s", strings.Join(args, " "))
	}
	out, err := RunCommandStreamed(ctx, clog, "systemctl", args...)
	if err != nil {
		return fmt.Errorf("systemctl %s failed: %w (%s)", strings.Join(args, " "), err, strings.TrimSpace(out))
	}
	return nil
}

// InstallBinaryArchive downloads checksums, verifies the selected architecture tarball,
// and extracts the requested binaries into opts.Paths.BinDir().
func InstallBinaryArchive(ctx context.Context, componentTag string, rel ComponentRelease, archivePrefix, detectedArch string, binaryNames []string, opts InstallOptions, logger *logging.Logger) error {
	archCandidates, err := MapUpstreamArch(detectedArch)
	if err != nil {
		return err
	}
	var clog *logging.ComponentLogger
	if logger != nil {
		clog = logger.WithComponent(componentTag)
		clog.Info("Fetching %s %s SHA256 checksums from %s", rel.Name, rel.Label, rel.ChecksumsURL)
	}

	sums, err := FetchChecksums(ctx, opts.HTTPClient, rel.ChecksumsURL)
	if err != nil {
		return err
	}

	var archiveName, expectedSHA string
	for _, arch := range archCandidates {
		candidate := fmt.Sprintf("%s-%s.linux-%s.tar.gz", archivePrefix, rel.Version, arch)
		if sum, ok := sums[candidate]; ok {
			archiveName = candidate
			expectedSHA = sum
			break
		}
	}
	if archiveName == "" {
		return fmt.Errorf("no %s %s release archive found in checksums for architecture %q", rel.Name, rel.Label, detectedArch)
	}

	tmpDir, err := os.MkdirTemp("", "sm-"+componentTag+"-*")
	if err != nil {
		return fmt.Errorf("create temp staging directory: %w", err)
	}
	defer os.RemoveAll(tmpDir)

	archivePath := filepath.Join(tmpDir, archiveName)
	archiveURL := fmt.Sprintf("%s/%s", rel.UpstreamSource, archiveName)
	if err := DownloadFile(ctx, opts.HTTPClient, archiveURL, archivePath, logger); err != nil {
		return err
	}

	actualSHA, err := VerifyFileSHA256(archivePath, expectedSHA)
	if err != nil {
		if clog != nil {
			clog.Error("Checksum verification failed: %v", err)
		}
		return err
	}
	if clog != nil {
		clog.Success("%s checksum verified (sha256=%s)", rel.Name, actualSHA)
	}

	if err := ExtractBinariesFromTarGz(archivePath, opts.Paths.BinDir(), binaryNames, logger); err != nil {
		return err
	}
	return nil
}

// RunCommandStreamed executes a subprocess while streaming stdout and stderr lines
// immediately to the component logger and capturing combined output.
func RunCommandStreamed(ctx context.Context, clog *logging.ComponentLogger, name string, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return "", fmt.Errorf("stdout pipe for %s: %w", name, err)
	}
	stderr, err := cmd.StderrPipe()
	if err != nil {
		return "", fmt.Errorf("stderr pipe for %s: %w", name, err)
	}

	if err := cmd.Start(); err != nil {
		return "", fmt.Errorf("start %s: %w", name, err)
	}

	var (
		mu       sync.Mutex
		lines    []string
		wg       sync.WaitGroup
		readPipe = func(r io.Reader, isErr bool) {
			defer wg.Done()
			scanner := bufio.NewScanner(r)
			scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)
			for scanner.Scan() {
				line := scanner.Text()
				mu.Lock()
				lines = append(lines, line)
				mu.Unlock()
				if clog != nil && strings.TrimSpace(line) != "" {
					if isErr {
						clog.Warn("[%s] %s", name, line)
					} else {
						clog.Info("[%s] %s", name, line)
					}
				}
			}
		}
	)

	wg.Add(2)
	go readPipe(stdout, false)
	go readPipe(stderr, true)
	wg.Wait()

	waitErr := cmd.Wait()
	return strings.Join(lines, "\n"), waitErr
}

// InspectServiceJournalLogs prints systemd status and recent journald logs for
// each installed service and outputs follow commands without blocking.
func InspectServiceJournalLogs(services []string, logger *logging.Logger, out io.Writer) {
	if out == nil {
		out = os.Stdout
	}
	if len(services) == 0 {
		return
	}

	fmt.Fprintln(out, "\n============================================================")
	fmt.Fprintln(out, "  Service Status & Recent Journald Logs")
	fmt.Fprintln(out, "============================================================")

	for _, svc := range services {
		fmt.Fprintf(out, "\n--- %s ---\n", svc)
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		statusOut, _ := exec.CommandContext(ctx, "systemctl", "status", "--no-pager", "-n", "5", svc).CombinedOutput()
		cancel()
		if trimmed := strings.TrimSpace(string(statusOut)); trimmed != "" {
			fmt.Fprintln(out, trimmed)
		}

		ctxJ, cancelJ := context.WithTimeout(context.Background(), 5*time.Second)
		jOut, _ := exec.CommandContext(ctxJ, "journalctl", "-u", svc, "-n", "10", "--no-pager").CombinedOutput()
		cancelJ()
		if trimmed := strings.TrimSpace(string(jOut)); trimmed != "" {
			fmt.Fprintf(out, "Recent logs:\n%s\n", trimmed)
		} else {
			fmt.Fprintln(out, "Recent logs: (no journal entries yet)")
		}
	}

	fmt.Fprintln(out, "\nFollow Individual Service Logs:")
	var combinedArgs []string
	for _, svc := range services {
		fmt.Fprintf(out, "  journalctl -u %s -f\n", svc)
		combinedArgs = append(combinedArgs, "-u", svc)
	}
	fmt.Fprintf(out, "\nFollow All Monitoring Service Logs:\n  journalctl %s -f\n", strings.Join(combinedArgs, " "))
	fmt.Fprintln(out, "============================================================")

	if logger != nil {
		logger.WithComponent("journald").Info("Displayed service status and journalctl follow commands for %d service(s)", len(services))
	}
}
