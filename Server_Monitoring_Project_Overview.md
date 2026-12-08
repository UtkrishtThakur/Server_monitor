# Server Monitoring

## Product Overview & Architecture

**Version:** 2.0\
**Status:** Proposed architecture\
**Platform:** Linux (initial targets: x86_64 and ARM64)

## 1. Product vision

Server Monitoring is a self-hosted Linux observability product that
gives administrators one place to understand a server's health,
resources, containers, processes, hardware and filesystem. A single Go
command-line executable installs and manages the product. Users access a
purpose-built web dashboard.

We reuse mature components for metrics collection, time-series storage
and alert routing, while building our own control plane, filesystem
intelligence and user experience.

## 2. Goals

-   Simple installation, configuration, upgrades and removal through one
    CLI.
-   Broad visibility into CPU, memory, storage, network, processes,
    hardware and the operating system.
-   Docker/container monitoring when a supported runtime is present.
-   A searchable filesystem map with directory hierarchy and storage
    analysis.
-   One integrated dashboard for metrics, diagnostics and alerts.
-   Linux distribution independence through capability detection rather
    than package-manager assumptions.
-   Low resource overhead, secure defaults and clear reporting of
    unavailable capabilities.

## 3. High-level architecture

``` text
Linux host: /proc, /sys, cgroups, mounts, network interfaces
                         |
             Collectors and exporters
       Node Exporter | cAdvisor | Process Exporter
        Custom Go collectors | Filesystem Engine
                 /                    \
                v                      v
          Prometheus                 SQLite
       metrics and history       filesystem inventory
                \                    /
                 v                  v
                  Go Control Plane / API
                           |
                    React Dashboard
                           |
                 Prometheus + Alertmanager
                   metrics and alerts
```

Exporters expose metrics for Prometheus to scrape. The Go API provides
authenticated, product-oriented endpoints to the dashboard. Filesystem
metadata stays in SQLite; individual paths are not Prometheus labels.

## 4. Components and responsibilities

  -----------------------------------------------------------------------
  Component               Technology              Responsibility
  ----------------------- ----------------------- -----------------------
  Installer and CLI       Go                      Detect host
                                                  capabilities; install,
                                                  configure, start,
                                                  update, diagnose and
                                                  uninstall.

  Monitoring daemon /     Go                      Supervise services,
  control plane                                   expose the API, report
                                                  health and coordinate
                                                  configuration.

  Host metrics            Node Exporter           Standard Linux CPU,
                                                  memory, filesystem,
                                                  disk, network and
                                                  kernel metrics.

  Container metrics       cAdvisor                Container CPU, memory,
                                                  network and block-I/O
                                                  metrics where
                                                  supported.

  Process metrics         Process Exporter /      Process-level resource
                          custom collector        metrics.

  Custom collectors       Go                      Docker metadata,
                                                  hardware information
                                                  and system diagnostics.

  Metrics database        Prometheus              Scrape, retain and
                                                  query time-series
                                                  metrics using PromQL.

  Alerting                Prometheus rules +      Evaluate alert
                          Alertmanager            conditions, group and
                                                  route alerts, manage
                                                  silences and
                                                  notifications.

  Filesystem intelligence Go                      Scan metadata, maintain
                                                  the directory index,
                                                  detect changes and
                                                  calculate storage
                                                  summaries.

  Filesystem inventory    SQLite                  Store paths, parent
                                                  relationships, types,
                                                  sizes, ownership,
                                                  permissions, timestamps
                                                  and scan state.

  Backend API             Go, REST/JSON           Authenticate requests
                                                  and expose metrics,
                                                  inventory, alerts,
                                                  system information and
                                                  component health.

  Web dashboard           React + TypeScript +    Present overview,
                          Vite                    charts,
                                                  container/process
                                                  views, filesystem
                                                  explorer, alerts and
                                                  settings.

  Visualization           Apache ECharts          Render time-series
                                                  charts, gauges,
                                                  treemaps and other
                                                  visualizations.

  UI styling              Tailwind CSS + Lucide   Consistent responsive
                                                  interface and icons.

  Linux service           systemd initially       Start the daemon at
  integration                                     boot and manage its
                                                  lifecycle.
  -----------------------------------------------------------------------

Grafana is not part of the default product. We own the dashboard;
Prometheus and Alertmanager remain the metrics and alerting foundation.

## 5. What the product monitors

-   **CPU:** topology, utilization, load, frequency and supported
    thermal data.
-   **Memory:** total, available, used, cache, swap, pressure and
    process consumption.
-   **Storage:** devices, partitions, mount points, capacity, inodes,
    throughput and I/O; SMART health when supported and permitted.
-   **Network:** interface state, throughput, packets, errors, drops and
    selected connection statistics.
-   **Processes and services:** process resource usage, process state
    and selected service health.
-   **Containers:** Docker state and resource metrics; image, volume and
    network metadata where accessible.
-   **Hardware and OS:** kernel, distribution, architecture and
    available sensor/device information.
-   **Filesystem map:** directory hierarchy, file metadata, directory
    sizes, counts, largest paths and optional snapshots.
-   **Monitoring health:** exporter availability, scrape failures, scan
    errors, permission gaps and alert status.

The UI must distinguish unsupported, not installed, permission denied
and temporarily unavailable from a real value of zero.

## 6. Filesystem intelligence

The filesystem engine is a key differentiator. It builds a searchable
metadata index of configured host mount points and presents it as an
expandable directory tree.

The initial scan records metadata without reading file contents.
Filesystem notifications can accelerate updates, but periodic
reconciliation is required because event queues can overflow and mounts
can change. SQLite stores the hierarchy and metadata. The dashboard
displays directory sizes, file counts, largest paths and drill-down
views.

The scanner must handle permissions, symlinks, hard links, mount
boundaries, deleted files and concurrent changes. It must not follow
symlinks outside configured roots or double-count mounts and hard links.
Exclude or separately handle `/proc`, `/sys`, `/dev`, `/run` and Docker
overlay internals by default. Make exclusions configurable.

Per-file paths belong in SQLite/API responses, not Prometheus labels, to
avoid high-cardinality time series. The scanner is read-only and
metadata-only by default.

## 7. Installation and runtime

The distribution artifact is one Go CLI executable per supported Linux
architecture. It is the installer and manager---not a monolithic binary
containing every third-party service.

``` bash
server-monitoring doctor
server-monitoring install
server-monitoring configure
server-monitoring status
server-monitoring logs
server-monitoring update
server-monitoring uninstall
```

Installation detects architecture, kernel, init system, cgroups, mounts
and container runtime; checks prerequisites and ports; creates a
dedicated service account and standard directories; installs pinned
component binaries; verifies checksums/signatures; writes configuration;
provisions Prometheus rules; creates the local administrator account;
installs the host service; and verifies health.

Suggested locations:

``` text
/opt/server-monitoring/       application and managed component binaries
/etc/server-monitoring/       configuration and protected secrets
/var/lib/server-monitoring/   Prometheus data and SQLite inventory
/var/log/server-monitoring/   product logs
```

systemd is the first service integration. OpenRC and other init systems
can follow through adapters. Keep a foreground mode for debugging.
Installation must be idempotent; upgrades should support rollback;
uninstall must ask whether persistent data should be retained.

## 8. Dashboard and API

The dashboard sections are:

1.  **Overview:** host identity, health, uptime, resource summaries and
    active alerts.
2.  **CPU & Memory:** historical trends, per-core data, pressure and
    process breakdown.
3.  **Storage & Hardware:** disks, partitions, capacity, I/O and
    supported device health.
4.  **Network:** interface throughput, errors and connection
    information.
5.  **Containers:** container state, resource usage and metadata.
6.  **Processes & Services:** resource consumption and service health.
7.  **Filesystem:** searchable tree, usage treemap, largest paths and
    metadata.
8.  **Alerts:** active/resolved alerts, history and silences.
9.  **Diagnostics:** collector status, scrape failures, permissions and
    scan errors.
10. **Settings:** users, retention, intervals, exclusions, updates and
    integrations.

The browser communicates only with the authenticated Go API. The API
uses reviewed PromQL templates and controlled query parameters rather
than exposing unrestricted Prometheus access. It also reads SQLite and
obtains alert information from Alertmanager.

Initial endpoint groups:

``` text
/api/v1/overview
/api/v1/system
/api/v1/metrics/{cpu,memory,storage,network}
/api/v1/containers
/api/v1/processes
/api/v1/filesystem/{tree,usage,largest}
/api/v1/alerts
/api/v1/collectors
/api/v1/health
/api/v1/settings
```

## 9. Security and reliability

-   Run the daemon as a dedicated unprivileged account wherever
    possible; elevate only collectors that require it.
-   A read-only Docker socket mount does not make Docker API access
    read-only. Use a restricted API proxy or narrowly scoped collector.
-   Bind Prometheus and exporter endpoints to loopback/private
    interfaces by default.
-   Protect dashboard sessions, hash passwords securely, use TLS for
    remote access and apply CSRF protections where applicable.
-   Store secrets with restrictive permissions and never log credentials
    or tokens.
-   Keep host scanning read-only; apply query timeouts, response limits,
    rate limits and bounded retention.
-   Restart failed services with backoff and expose accurate health.
-   Pin third-party versions and verify downloaded artifacts.
-   Report missing permissions and unsupported hardware explicitly.

## 10. Implementation roadmap

  -----------------------------------------------------------------------
  Phase                               Deliverable
  ----------------------------------- -----------------------------------
  1\. Foundation                      Go CLI, host detection,
                                      configuration, service integration
                                      and verified component installer.

  2\. Core monitoring                 Node Exporter, Prometheus, Go API,
                                      health checks and
                                      CPU/memory/storage/network metrics.

  3\. Dashboard                       React application, authentication,
                                      charts, navigation and overview.

  4\. Container/process visibility    cAdvisor, Docker metadata, process
                                      metrics and dashboard pages.

  5\. Filesystem intelligence         Go scanner, SQLite schema,
                                      reconciliation, search and
                                      explorer.

  6\. Alerts and diagnostics          Prometheus rules, Alertmanager
                                      integration and collector
                                      diagnostics.

  7\. Production hardening            Upgrade/rollback, backup/restore,
                                      security review, performance tests
                                      and release automation.

  8\. Compatibility expansion         More distributions, init systems,
                                      cgroup modes and ARM devices.
  -----------------------------------------------------------------------

## 11. Definition of success

A new user should be able to install the product on a supported Linux
server without manually configuring exporters or dashboards, reboot the
server and have monitoring resume automatically, then understand the
machine's health from one interface.

Release acceptance must verify metric accuracy against trusted system
tools, container visibility where Docker is available, filesystem
correctness across permissions/symlinks/mounts, bounded Prometheus
cardinality, reboot and restart recovery, safe upgrades and rollback,
secure defaults, clear diagnostics, and measured CPU/RAM/disk overhead
on defined test machines.

**Product principle:** reuse mature infrastructure for collection,
time-series storage and alert routing; build our own control plane,
filesystem intelligence and user experience. The result should be simple
to install, honest about what it can observe, efficient on the host and
maintainable across Linux distributions.
