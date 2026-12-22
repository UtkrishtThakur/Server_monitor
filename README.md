# Server Monitoring

A self-hosted, hardened Linux observability stack that gives administrators a single, zero-public-port dashboard for host metrics, live process-to-port attribution, container resource usage, scrape health, and real-time `journalctl` logs.

## Key Features

- **Live btop-style rolling charts** — Apache ECharts area/line graphs on the **Overview** tab backed by Prometheus `/api/v1/query_range` (`5m`, `15m`, `1h`, `6h` windows, `Live / Pause` toggle, `4s` scrape interval).
- **Cross-user port & process attribution** — Standalone Linux-native Go exporter (`Port_Viewer`) parsing `/proc/net/{tcp,tcp6,udp,udp6}` and `/proc/[PID]/fd/*` to attribute listening TCP and bound UDP sockets to exact host PIDs, process names, users, and executables (plus `server_monitoring_port_viewer_unattributed_sockets` observability).
- **Restricted container monitoring (optional)** — `cAdvisor` runs behind a Distroless, non-root, read-only `docker-proxy` (`GET`/`HEAD` allowlist only, sensitive fields redacted) over an internal-only Docker network.
- **Live host log streaming** — Server-Sent Events (SSE) endpoint streaming real-time `journalctl` output with a strict component unit allowlist and explicit error reporting.
- **Security-first defaults** — Argon2id password hashing, `0600` `deploy/auth.json`, HMAC-SHA256 signed `HttpOnly` / `SameSite=Strict` cookies, strict PromQL preset allowlists, and `127.0.0.1`-only port bindings.

---

## Current Architecture

```text
Linux host (/proc, /sys, /var/log/journal, /etc/machine-id, /var/run/docker.sock)
  ├── node-exporter    (127.0.0.1:9100)  ──┐
  ├── process-exporter (127.0.0.1:9256)  ──┼──► prometheus (127.0.0.1:9090, 4s scrape, 15d TSDB)
  ├── port-viewer      (host net, :9257) ──┤        ▲
  └── [optional --profile cadvisor]        │        │ HTTP API (/api/v1/targets, query, query_range)
       docker.sock:ro -> docker-proxy      │        │
         -> server-monitoring-cadvisor-net │   api (127.0.0.1:8081)
           -> cadvisor (127.0.0.1:8080)  ──┘     ├── Embedded React/Vite/Tailwind/ECharts SPA (Web/dist)
                                                 ├── Argon2id auth (deploy/auth.json, 0600)
                                                 └── journalctl SSE (/var/log/journal:ro)
```

### Containers & Networks

| Service | Container Name | Image / Build | Network(s) | Host Bind | Purpose |
|---|---|---|---|---|---|
| `api` | `server-monitoring-api` | `API/Dockerfile.runtime` (multi-stage: `node:20-alpine` → `golang:1.23.6-bookworm` → `debian:bookworm-slim`) | `server-monitoring-net` | `127.0.0.1:8081` | Auth, allowlisted Prometheus API proxy, SSE `journalctl`, embedded React SPA |
| `prometheus` | `server-monitoring-prometheus` | `prom/prometheus:v3.13.7` | `server-monitoring-net` | `127.0.0.1:9090` | Scrapes all exporters every `4s` (`evaluation_interval: 15s`), `15d` retention |
| `node-exporter` | `server-monitoring-node-exporter` | `prom/node-exporter:v1.13.1` | `server-monitoring-net` | `127.0.0.1:9100` | Host CPU, memory, disk, and network metrics |
| `process-exporter` | `server-monitoring-process-exporter` | `ncabatoff/process-exporter:0.8.7` | `server-monitoring-net` | `127.0.0.1:9256` | Process-group resource metrics (`{{.Comm}}`) |
| `port-viewer` | `server-monitoring-port-viewer` | `Port_Viewer/Dockerfile.runtime` (Distroless static) | `host` (`pid: host`) | `:9257` (scraped via `host.docker.internal:9257`) | Active TCP `LISTEN` & UDP bound sockets with PID/process/user/exe |
| `docker-proxy` *(profile: `cadvisor`)* | `server-monitoring-docker-proxy` | `gcr.io/distroless/static-debian12:nonroot` (pinned digest) | `server-monitoring-cadvisor-net` (`internal: true`) | None | Read-only Docker API proxy (`GET`/`HEAD` allowlist, secret redaction) |
| `cadvisor` *(profile: `cadvisor`)* | `server-monitoring-cadvisor` | `ghcr.io/google/cadvisor:v0.56.2` (pinned digest) | `server-monitoring-cadvisor-net`, `server-monitoring-net` | `127.0.0.1:8080` | Container CPU, memory, and network metrics |

---

## Security & Hardening Posture

- **Zero public port exposure** — Every published port binds strictly to `127.0.0.1` (`8081`, `9090`, `9100`, `9256`, `8080`).
- **Least-privilege containers** — All 7 services enforce `cap_drop: [ALL]`, `no-new-privileges:true`, `read_only: true` (small `tmpfs` only where required), and `restart: unless-stopped`.
- **Scoped `port-viewer` capabilities** — Only `port-viewer` receives `DAC_READ_SEARCH`, `SYS_PTRACE`, and `apparmor:unconfined` (required on Ubuntu 22.04 so AppArmor does not block reading other PIDs' `/proc/[PID]/fd/*`). Never reads `/proc/[PID]/cmdline` or `/proc/[PID]/environ`.
- **Isolated Docker socket access** — Raw `/var/run/docker.sock` is **never** mounted into `cadvisor` or `api`. Only `docker-proxy` mounts it `:ro` with `group_add: ["${DOCKER_GID}"]` inside the internal-only `server-monitoring-cadvisor-net`.
- **Authentication & API guardrails** —
  - Argon2id password hashing + 32-byte random HMAC-SHA256 signing secret stored in `deploy/auth.json` (`0600`, gitignored).
  - Signed `sm_session` cookie (`HttpOnly`, `SameSite=Strict`, configurable `SECURE_COOKIE`).
  - Protected routes return `401 Unauthorized` without a valid session cookie.
  - Arbitrary PromQL is never accepted; `/api/v1/metrics/query` and `/api/v1/metrics/range` accept only allowlisted presets (`cpu`, `memory`, `disk`, `network`, `processes`).
  - `/api/v1/logs/stream` enforces `AllowedLogUnits` (`node-exporter`, `cadvisor`, `docker-proxy`, `process-exporter`, `port-viewer`, `prometheus`, `api`) and emits explicit SSE `event: error` on `journalctl` failure.

### API Endpoints

| Method | Path | Auth | Description |
|---|---|---|---|
| `GET` | `/api/v1/health` | Public | Liveness probe (`{"service":"server-monitoring-api","status":"ok"}`) |
| `POST` | `/api/v1/auth/login` | Public | Verifies password against `auth.json`, sets `sm_session` cookie |
| `POST` | `/api/v1/auth/logout` | Public | Clears `sm_session` cookie |
| `GET` | `/api/v1/status` | Protected | Prometheus scrape targets (`job`, `endpoint`, `health`, `last_scrape`, `last_error`) |
| `GET` | `/api/v1/ports` | Protected | Active TCP/UDP ports + `unattributed_sockets` count |
| `GET` | `/api/v1/containers` | Protected | cAdvisor container stats (supports both `name!=""` and `/system.slice/docker-*.scope` fallback) |
| `GET` | `/api/v1/metrics/query?q=<preset>` | Protected | Instant query for allowlisted preset |
| `GET` | `/api/v1/metrics/range?q=<preset>&window=<5m\|15m\|1h\|6h>` | Protected | Range query for rolling charts (`5m`/`15m` → `5s` step, `1h` → `15s`, `6h` → `60s`) |
| `GET` | `/api/v1/logs/stream?component=<optional>` | Protected | Live SSE `journalctl -f -n 50 --no-pager` stream |

---

## Repository Layout

```text
Server_Monitoring/
├── docker-compose.yml            # Full 7-service stack (cadvisor profile optional)
├── .env.example                  # Portable environment variable template
├── .gitignore                    # Excludes .env, deploy/auth.json, Web/node_modules, Web/dist
├── start.sh                      # Interactive single-entry bootstrapper (--dry-run supported)
├── deploy/
│   ├── prometheus.yml            # 4s scrape config using internal DNS names
│   ├── process-exporter.yml      # {{.Comm}} process grouping rules
│   ├── server-monitoring.service # systemd oneshot unit for reboot persistence
│   └── install-systemd.sh        # Unit validator & installer (--dry-run, --enable-cadvisor)
├── API/                          # Independent Go 1.23 control plane API module
│   ├── cmd/server-monitoring-api/main.go
│   ├── internal/{auth,prom,server}/
│   ├── Dockerfile.runtime        # Builds Web/dist + embeds into Go API + debian:bookworm-slim
│   └── build.sh
├── Port_Viewer/                  # Independent Go 1.23 Linux /proc port attribution exporter
│   ├── cmd/port-viewer/main.go
│   ├── internal/{discovery,process,exporter}/
│   ├── tests/
│   ├── Dockerfile.runtime        # Distroless static runtime
│   └── build.sh
├── Web/                          # React 18 + TypeScript + Vite + Tailwind + ECharts UI
│   └── src/
│       ├── App.tsx
│       └── components/LiveChart.tsx
└── Setup/                        # Standalone Go 1.23 host installer CLI & docker-proxy source
    ├── cmd/docker-proxy/main.go
    ├── proxy/docker_proxy.go
    ├── loader/
    └── build.sh
```

---

## Quick Start (After `git clone`)

```bash
git clone <repo-url> Server_Monitoring
cd Server_Monitoring
chmod +x start.sh deploy/install-systemd.sh

# 1. Inspect detected host UIDs/GIDs without modifying anything
./start.sh --dry-run

# 2. Configure .env, set admin password (Argon2id -> deploy/auth.json), and launch
./start.sh

# 3. Optional: enable systemd reboot persistence
sudo ./deploy/install-systemd.sh                      # default stack
sudo ./deploy/install-systemd.sh --enable-cadvisor    # with cAdvisor profile
```

### Accessing the Dashboard Privately

- **SSH tunnel (recommended):**
  ```bash
  ssh -L 8081:127.0.0.1:8081 <user>@<server>
  # Open http://127.0.0.1:8081/
  ```
- **Tailscale Serve (private HTTPS):**
  ```bash
  tailscale serve --bg 127.0.0.1:8081
  ```
- **Traefik / Reverse Proxy (HTTPS):** route only to `127.0.0.1:8081` and set `SECURE_COOKIE=true` in `.env`.

---

## Dashboard Views

- **Overview** — Compact exporter health bar (`X / Y up`), `5m` / `15m` / `1h` / `6h` window selector, `Live / Pause` toggle, and live rolling ECharts cards for CPU, Memory, Disk, Network Throughput, and Process Groups.
- **Ports** — Searchable table of listening TCP and bound UDP sockets with PID, process name, user, and executable, plus a warning banner whenever `unattributed_sockets > 0`.
- **Containers** — Searchable cAdvisor container table (name, image, CPU %, memory, network RX/TX, last seen) with a clear notice if the `cadvisor` profile is disabled.
- **Status** — Prometheus scrape target health table (`job`, `endpoint`, `health`, `last_scrape`, `last_error`).
- **Logs** — Live SSE `journalctl` viewer with component filter, Pause/Resume, Clear, and auto-scroll.

---

## Future Scope / Roadmap

- **Alerting & Notifications** — Prometheus Alertmanager rules and webhook integrations (email, Telegram, Discord) for sustained CPU/RAM pressure, low disk space, down scrape targets, and elevated `unattributed_sockets`.
- **File Structure Mapping** — Read-only filesystem tree explorer for safely inspecting server layout, project roots, and permission boundaries.
- **Per-Directory Disk Usage** — Lightweight `du`-style or scheduled exporter breakdown tracking disk consumption per directory, Docker volumes, and log folders over time.
- **Additional Polish** — Multi-host Prometheus federation, container name/image enrichment via `docker-proxy` on containerd-snapshotter hosts, and automated Prometheus TSDB backup/restore scripts.
