# Server Monitoring Port Viewer (V1)

Standalone Linux port-detection and process-attribution exporter built in Go.
It inspects `/proc/net` and `/proc/[PID]/fd`, correlates listening TCP and bound
UDP sockets with their owning host processes, and exposes the latest snapshot
as Prometheus metrics.

V1 intentionally does **not** include historical tracking, a database, a
frontend, firewall management, eBPF, or direct Docker socket access.

## Directory Layout

```text
Port_Viewer/
├── cmd/port-viewer/     # CLI entrypoint, flags, signal handling
├── internal/
│   ├── discovery/       # /proc/net/{tcp,tcp6,udp,udp6} parser
│   ├── process/         # /proc/[PID]/fd inode correlation and metadata lookup
│   └── exporter/        # Snapshot manager, Prometheus Collector, HTTP handler
├── tests/               # Fixture end-to-end test and build-tagged realhost test
├── bin/                 # Compiled output (port-viewer)
├── Dockerfile           # Go 1.23.6 builder image
├── go.mod / go.sum
├── build.sh             # Independent Docker-first build script
└── README.md
```

## Supported Protocols and Socket States

| File | Protocol | Family | Included State |
|---|---|---|---|
| `/proc/net/tcp` | `tcp` | IPv4 | `LISTEN` (`0x0A`) reported as `listening` |
| `/proc/net/tcp6` | `tcp` | IPv6 | `LISTEN` (`0x0A`) reported as `listening` |
| `/proc/net/udp` | `udp` | IPv4 | Bound unconnected (`0x07`) with local port > 0 reported as `bound` |
| `/proc/net/udp6` | `udp` | IPv6 | Bound unconnected (`0x07`) with local port > 0 reported as `bound` |

- Established TCP connections and outbound ephemeral TCP connections are excluded.
- Connected outbound UDP sockets (`0x01`) and unbound UDP sockets (port `0`) are excluded.
- Missing `/proc/net/tcp6` or `/proc/net/udp6` files are tolerated (e.g., when IPv6 is disabled).
- IPv4-mapped IPv6 addresses are preserved in standard `::ffff:x.x.x.x` form (via `net/netip`).

## Process Attribution

For each discovered socket inode, Port Viewer scans `/proc/[PID]/fd/*` symlinks
for `socket:[inode]` targets and reads minimal metadata only for matched PIDs:

- `/proc/[PID]/comm` → `process_name`
- `/proc/[PID]/exe` → `executable` (when accessible, otherwise `unknown`)
- `/proc/[PID]/status` (`Uid:` real UID) → resolved to username via `/etc/passwd` (falls back to numeric UID string if lookup fails)

Command-line arguments (`/proc/[PID]/cmdline`) and environment variables
(`/proc/[PID]/environ`) are **never** read.

Edge cases handled:
- Multiple distinct PIDs sharing the same socket inode are all preserved.
- Duplicated file descriptors for the same inode within one PID are deduplicated.
- One PID owning multiple sockets/ports reports all of them.
- Processes exiting mid-scan or returning permission errors do not abort the scan.
- Sockets with no identifiable owning PID (or inode `0`) are reported with `unknown` for `pid`, `process_name`, `user`, and `executable`.

### Docker NAT Limitation

Port Viewer does not access the Docker socket and does not perform container
attribution. Docker ports published purely through kernel NAT (`iptables` /
`nftables` DNAT) may not have an ordinary listening socket visible in the host
`/proc/net` tables. Ports forwarded by `docker-proxy` show the host
`docker-proxy` process owning the socket, not the process inside the container.

## Prometheus Metrics

Default listen address: `127.0.0.1:9257`  
Default scan interval: `2s`  
Endpoints: `/metrics` (Prometheus exposition format), `/healthz` (`200 OK`, `ok`)

| Metric | Type | Labels | Meaning |
|---|---|---|---|
| `server_monitoring_port_info` | Gauge (`1`) | `protocol`, `address`, `port`, `state`, `pid`, `process_name`, `user`, `executable` | Occupied TCP listening or UDP bound port attributed to a host process. |
| `server_monitoring_port_viewer_scan_success` | Gauge | — | `1` if the latest scan attempt succeeded, `0` otherwise. |
| `server_monitoring_port_viewer_scan_duration_seconds` | Gauge | — | Duration of the latest scan attempt in seconds. |
| `server_monitoring_port_viewer_last_scan_timestamp_seconds` | Gauge | — | Unix timestamp of the last **successful** scan (`0` before first success). |
| `server_monitoring_port_viewer_unattributed_sockets` | Gauge | — | Number of discovered sockets whose process owner fell back to `unknown`. |

HTTP scrapes read an immutable latest snapshot under a read lock and never
trigger overlapping `/proc` scans. When a scan fails, the previous successful
snapshot entries and `last_scan_timestamp_seconds` are preserved while
`scan_success` switches to `0`, so Prometheus can alert on both failed and stale
scans. Duplicate `(protocol, address, port, state, pid, process_name, user, executable)`
tuples (for example, `SO_REUSEPORT` sockets) are deduplicated per snapshot.

### Example Prometheus Scrape Configuration

```yaml
- job_name: 'server-monitoring-port-viewer'
  scrape_interval: 15s
  static_configs:
    - targets:
        - '127.0.0.1:9257'
```

### Future Data Flow

```text
Linux host
    |
    v
Port Viewer discovery engine
    |
    v
Port Viewer /metrics
    |
    v
Prometheus
    |
    v
Main Server Monitoring backend
    |
    v
Prometheus HTTP API
    |
    v
Frontend API
    |
    v
Server Monitoring dashboard
```

## Permissions and Security

### Why unprivileged execution cannot attribute all processes

`/proc/net/{tcp,tcp6,udp,udp6}` are normally world-readable (`0444`), so socket
discovery usually works without elevated privileges. However, reading another
user's `/proc/[PID]/fd/*` symlinks and `/proc/[PID]/exe` symlink is gated by
the Linux kernel's `ptrace_may_access(task, PTRACE_MODE_READ_FSCREDS)` check
and directory permissions on `/proc/[PID]/fd`.

Running as an ordinary unprivileged user will only attribute processes owned by
that user; other users' sockets will still be reported, but with `unknown`
ownership.

### Least-privilege systemd configuration

Avoid running with `CAP_SYS_ADMIN`, `--privileged`, or unrestricted host
mounts. To grant host-wide socket-to-process attribution to a dedicated
non-root systemd service user, grant only the two capabilities required to
inspect `/proc/[PID]/fd` and `/proc/[PID]/exe` across users:

- `CAP_DAC_READ_SEARCH`: allows traversing/reading `/proc/[PID]/fd` directories owned by other users.
- `CAP_SYS_PTRACE`: satisfies `ptrace_may_access(..., PTRACE_MODE_READ_FSCREDS)` when calling `readlink` on other users' `/proc/[PID]/fd/*` and `/proc/[PID]/exe`.

If `/proc` is mounted with `hidepid=1` or `hidepid=2`, add the service user to
the mount's `gid=` group (or rely on `CAP_SYS_PTRACE`) so other users' PIDs are
visible in `/proc`.

Example systemd hardening snippet:

```ini
[Service]
User=portviewer
ExecStart=/usr/local/bin/port-viewer --listen=127.0.0.1:9257 --interval=2s
AmbientCapabilities=CAP_DAC_READ_SEARCH CAP_SYS_PTRACE
CapabilityBoundingSet=CAP_DAC_READ_SEARCH CAP_SYS_PTRACE
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
ProtectKernelTunables=true
ProtectControlGroups=true
RestrictSUIDSGID=true
```

Security measures enforced by the binary:
- Binds to `127.0.0.1:9257` by default.
- Never executes external commands constructed from process metadata.
- Never reads `/proc/[PID]/cmdline` or `/proc/[PID]/environ`.
- Tolerates malformed or inaccessible `/proc` entries safely.
- Uses HTTP server read/write/idle timeouts and a scan timeout.

## Building

Requires Docker (Go does not need to be installed on the host).

```bash
cd Port_Viewer
./build.sh                  # Runs gofmt check, go vet, tests, and builds linux/amd64 -> bin/port-viewer
./build.sh --arch arm64     # Cross-compiles linux/arm64 -> bin/port-viewer-linux-arm64
./build.sh --skip-tests     # Builds without running unit tests
```

## CLI Flags

```text
--version       Print version and exit
--listen        HTTP listen address (default "127.0.0.1:9257")
--interval      Port discovery scan interval (default 2s)
--scan-timeout  Maximum duration allowed for a single scan (default 10s)
--proc-root     Path to proc filesystem root (default "/proc")
```

## Testing

Unit and fixture-based integration tests do not depend on live host ports:

- `internal/discovery/discovery_test.go`: TCP/UDP IPv4/IPv6 parsing, LISTEN/bound filtering, IPv4-mapped IPv6, malformed lines, optional IPv6 tables, missing proc root.
- `internal/process/process_test.go`: socket inode extraction, correlation, shared inodes, duplicate fds, multiple sockets per PID, inaccessible/disappearing processes, unknown owners, secret non-exposure.
- `internal/exporter/exporter_test.go`: Prometheus metric generation & parsing, label deduplication, failed/stale snapshot handling, recovery, non-overlapping scans, concurrent `/metrics` and `/healthz` scrapes.
- `tests/integration_test.go`: end-to-end fixture pipeline through `/metrics`.

A separate build-tagged real-host test is provided in `tests/realhost_test.go`:

```bash
go test -tags=realhost -v ./tests/...
```
