# FS_Mapper

Lightweight, read-only Go filesystem mapping daemon for Server Monitoring v2.

- Walks the mounted host root (`/hostfs`, mounted `:ro`) safely with `Lstat` (never follows symlinks).
- Skips pseudo-filesystems (`proc`, `sysfs`, `tmpfs`, `overlay`, etc.) and configurable excludes.
- Persists snapshots atomically (`temp -> fsync -> rename`) to `/data/fs-map/tree.json` and `meta.json`.
- Refreshes automatically every `24h` (`SCAN_INTERVAL=24h`) and computes `lastDiff` (added/removed counts and sample paths).
- Exposes internal-only HTTP endpoints on `:9258` (`GET /healthz`, `GET /api/fs/summary`, `GET /api/fs/tree?path=/&depth=3`, `GET /api/fs/children?path=/...`, `POST /api/fs/rescan`).

Build standalone: `./build.sh`
