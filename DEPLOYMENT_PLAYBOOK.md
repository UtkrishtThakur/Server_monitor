# Deployment Playbook (Agent & Human Runbook)

Target platforms: **Ubuntu 22.04+ LTS** (x86_64, Docker 28.x, cgroups v2) and **Arch Linux**.
This runbook is written so any human or autonomous agent can deploy, verify, troubleshoot, and update Server Monitoring without guessing.

---

## 1. Operating Rules & Safety Guardrails

These constraints are non-negotiable:

- **Never** bind any published port to `0.0.0.0`. All host ports must stay on `127.0.0.1` (`8081`, `9090`, `9100`, `9256`, `8080`; `port-viewer` uses `network_mode: host` on `:9257`).
- **Never** modify, attach to, or delete unrelated host Docker networks (`socket-proxy`, `internal`, `traefik-public`). This stack uses only `server-monitoring-net` and `server-monitoring-cadvisor-net`.
- **Never** add `privileged: true` or `SYS_ADMIN` / `NET_ADMIN` to any container.
- **Never** mount raw `/var/run/docker.sock` directly into `cadvisor` or `api`. Only `server-monitoring-docker-proxy` mounts it `:ro`.
- **Never** commit `.env` or `deploy/auth.json` to Git. Both are excluded in `.gitignore`.
- **Never** run destructive cleanup commands (`docker system prune`, `rm -rf` outside `server-monitoring` paths).

---

## 2. Environment & Parameter Reference

| Variable | Purpose | Auto-Detection Command | Typical Value |
|---|---|---|---|
| `MONITOR_ROOT` | Repo root directory used by `server-monitoring.service` | `pwd` | `/opt/server-monitoring` |
| `API_UID` | UID running `server-monitoring-api` (must own `deploy/auth.json`) | `id -u` | `1000` |
| `API_GID` | GID running `server-monitoring-api` | `id -g` | `1000` |
| `JOURNAL_GID` | Host `systemd-journal` GID for `:ro` journal access | `getent group systemd-journal \| cut -d: -f3` | `101` (Ubuntu) / `980` (Arch) |
| `DOCKER_GID` | Host `docker.sock` GID for `docker-proxy` `:ro` access | `stat -c '%g' /var/run/docker.sock` | `999` (Ubuntu) |
| `SECURE_COOKIE` | Set `Secure` attribute on `sm_session` cookie | `false` for SSH tunnel / HTTP; `true` for HTTPS | `false` |
| `AUTH_FILE` | Host path to Argon2id credential store (`0600`) | Default | `./deploy/auth.json` |
| `COMPOSE_PROFILES` | Set to `cadvisor` to enable container monitoring by default | Optional | *(unset)* or `cadvisor` |

> **Important:** If `stat -c '%g' /var/run/docker.sock` returns `65534` (sandboxed user namespace), re-check from inside a container:
> `docker run --rm -v /var/run/docker.sock:/var/run/docker.sock:ro alpine:latest stat -c '%u:%g %a' /var/run/docker.sock`

---

## 3. Phase-by-Phase Execution Playbook

### Phase 0 — Preflight & Leftover Detection
```bash
# Check Docker & Compose
docker --version && docker compose version

# Detect host GIDs
stat -c '%u:%g %a %n' /var/run/docker.sock
getent group systemd-journal

# Check for leftover systemd units or containers
systemctl list-units --all 'server-monitoring*' --no-pager || true
docker ps -a --filter 'name=server-monitoring'

# Check for occupied ports (8080, 8081, 9090, 9100, 9256, 9257)
ss -tlnp | grep -E ':(8080|8081|9090|9100|9256|9257)\b' || echo "All target ports free"

# Check for unlabelled leftover network
docker network ls --filter 'name=server-monitoring'
```
**Gate:** Confirm no unexpected host service occupies `8081`, `9090`, `9100`, `9256`, or `9257`.

### Phase 1 — Safe Leftover Cleanup (only if Phase 0 found old `server-monitoring*` artifacts)
```bash
# Stop/disable old standalone systemd units (only server-monitoring*)
sudo systemctl stop 'server-monitoring-*' 2>/dev/null || true
sudo systemctl disable 'server-monitoring-*' 2>/dev/null || true

# Remove old standalone network if Compose reports an incorrect label
docker network rm server-monitoring-cadvisor-net 2>/dev/null || true
```
**Gate:** `docker ps -a --filter 'name=server-monitoring'` shows no conflicting stopped containers.

### Phase 2 — Repository Setup & Dry Run
```bash
chmod +x start.sh deploy/install-systemd.sh
./start.sh --dry-run
```
**Gate:** Verify printed `DOCKER_GID` is **not** `65534`, `JOURNAL_GID` is numeric, and `MONITOR_ROOT` matches the install directory.

### Phase 3 — Production Launch
```bash
./start.sh
```
During execution, `start.sh`:
1. Prompts whether to enable optional **cAdvisor** (`y/N`).
2. Prompts for the **admin password** (no echo + confirmation) and writes Argon2id hash to `deploy/auth.json` (`0600`).
3. Writes `.env` (`0600`), preserving any existing overrides.
4. Validates `docker compose config -q`.
5. Runs `docker compose [--profile cadvisor] up -d --build`.
6. Polls `http://127.0.0.1:8081/api/v1/health`.

**Gate:** `curl -fsS http://127.0.0.1:8081/api/v1/health` returns `{"service":"server-monitoring-api","status":"ok"}`.

### Phase 4 — systemd Persistence
```bash
# Without cAdvisor:
sudo ./deploy/install-systemd.sh

# With cAdvisor:
sudo ./deploy/install-systemd.sh --enable-cadvisor
```
**Gate:** `systemctl is-enabled server-monitoring.service` returns `enabled`.

### Phase 5 — Post-Deploy Verification
```bash
# 1. All containers up
docker compose --profile cadvisor ps

# 2. All 5 Prometheus scrape targets report up == 1
curl -fsS http://127.0.0.1:9090/api/v1/query?query=up

# 3. Port Viewer reports 0 unattributed sockets
curl -fsS http://127.0.0.1:9257/metrics | grep server_monitoring_port_viewer_unattributed_sockets

# 4. Protected API rejects unauthenticated requests with 401
curl -s -o /dev/null -w "%{http_code}\n" http://127.0.0.1:8081/api/v1/status
```
**Gate:** All targets `up`, `unattributed_sockets == 0`, unauthenticated `/api/v1/status` returns `401`.

### Phase 6 — Private Remote Access
- **SSH tunnel (default, no TLS required):**
  ```bash
  ssh -L 8081:127.0.0.1:8081 <user>@<server>
  # Open http://127.0.0.1:8081/
  ```
- **Tailscale Serve (private HTTPS):**
  ```bash
  tailscale serve --bg 127.0.0.1:8081
  ```
- **Traefik / Reverse Proxy (HTTPS):** point upstream to `127.0.0.1:8081`, set `SECURE_COOKIE=true` in `.env`, and run `docker compose up -d api`.

---

## 4. Error & Failure Resolution Matrix

| Symptom | Root Cause | Exact Fix | Verification |
|---|---|---|---|
| `network server-monitoring-cadvisor-net was found but has incorrect label com.docker.compose.network` | Leftover network created outside Compose | `docker network rm server-monitoring-cadvisor-net` then re-run `docker compose --profile cadvisor up -d` | `docker network inspect server-monitoring-cadvisor-net` shows Compose labels |
| `port-viewer` shows `down` / timeout in Prometheus | `UFW` blocking Docker bridge subnet to host port `9257`, or missing `host.docker.internal:host-gateway` | `sudo ufw allow from 172.16.0.0/12 to any port 9257 proto tcp` and confirm `extra_hosts: ["host.docker.internal:host-gateway"]` on `prometheus` | `curl -fsS http://127.0.0.1:9090/api/v1/query?query=up` shows `port-viewer` = `1` |
| `unattributed_sockets > 0` (e.g., `30` unknown PIDs on Ubuntu 22.04) | AppArmor (`docker-default`) blocks reading other PIDs' `/proc/[PID]/fd/*`, or `/proc` mounted with `hidepid` | Confirm `security_opt: [no-new-privileges:true, apparmor:unconfined]` and `cap_add: [DAC_READ_SEARCH, SYS_PTRACE]` on `port-viewer` only; check `mount \| grep ' /proc '` for `hidepid` | `curl -fsS http://127.0.0.1:9257/metrics \| grep unattributed_sockets` returns `0` |
| `docker-proxy` logs permission denied / cAdvisor logs `upstream docker socket unavailable` | `DOCKER_GID` mismatch with `/var/run/docker.sock` (e.g., `65534` detected inside a sandbox) | Set `DOCKER_GID=$(stat -c '%g' /var/run/docker.sock)` in `.env` and run `docker compose --profile cadvisor up -d --force-recreate docker-proxy cadvisor` | `docker logs --tail 20 server-monitoring-cadvisor` has no `upstream docker socket unavailable` |
| `cAdvisor` emits `id="/system.slice/docker-*.scope"` with empty `name=""` | Docker uses containerd snapshotter (`containerd.sock` not mounted) | Expected when `containerd.sock` is not mounted; `API` automatically falls back to `docker-<12hex>` IDs in `GET /api/v1/containers` | Authenticated `GET /api/v1/containers` returns `cadvisor_up: true` |
| `systemd-analyze verify` warns about `snapd.service` `RestartMode` | Benign Ubuntu host unit warning unrelated to `server-monitoring.service` | Ignore if exit code is `0` and no error mentions `server-monitoring.service` | `systemctl is-enabled server-monitoring.service` |
| Overview shows `0 series` while `/api/v1/metrics/range` returns HTTP 200 | One preset request failing inside `Promise.all`, or browser/server clock skew | Ensure latest `Web/src/App.tsx` (`Promise.allSettled`) is rebuilt (`docker compose up -d --build api`); check `date -u` on host and client | Browser DevTools Network tab shows JSON `series` arrays and cards render curves |
| `docker exec server-monitoring-docker-proxy cat ...` fails | Expected — Distroless image has no `/bin/sh` or coreutils | Inspect from the host (`docker logs`, `docker inspect`) instead | N/A (working as hardened) |

---

## 5. Routine Operations & Rollback

### Update the stack
```bash
git pull
docker compose --profile cadvisor up -d --build
```

### Rotate the admin password
```bash
printf '%s\n' '<NEW_PASSWORD>' | ./API/bin/server-monitoring-api --set-password --auth-file=./deploy/auth.json
docker compose restart api
```

### Inspect logs
```bash
docker compose logs -f --tail 100 api
docker compose logs -f --tail 100 prometheus
docker compose logs -f --tail 100 port-viewer
```

### Cleanly stop / remove the stack (does not touch other host services)
```bash
docker compose --profile cadvisor down
# Note: Prometheus TSDB volume (prometheus_data) is preserved unless `-v` is passed.
```
