package loader

import "fmt"

// ComponentRelease defines the pinned upstream release metadata and host defaults
// for a monitoring component.
type ComponentRelease struct {
	Name           string
	Version        string
	Label          string
	IsLTS          bool
	UpstreamSource string
	ChecksumsURL   string
	ImageRef       string
	ImageDigest    string
	ListenAddr     string
	Port           int
	ServiceAccount string
	ServiceName    string
}

// StackVersions holds the central pinned version configuration for every component.
type StackVersions struct {
	NodeExporter    ComponentRelease
	Cadvisor        ComponentRelease
	ProcessExporter ComponentRelease
	PortViewer      ComponentRelease
	FSMapper        ComponentRelease
	Prometheus      ComponentRelease
	RetentionTime   string
}

// Versions is the single pinned source of truth for all monitoring components.
var Versions = StackVersions{
	NodeExporter: ComponentRelease{
		Name:           "Node Exporter",
		Version:        "1.13.1",
		Label:          "v1.13.1",
		IsLTS:          false,
		UpstreamSource: "https://github.com/prometheus/node_exporter/releases/download/v1.13.1",
		ChecksumsURL:   "https://github.com/prometheus/node_exporter/releases/download/v1.13.1/sha256sums.txt",
		ListenAddr:     "127.0.0.1:9100",
		Port:           9100,
		ServiceAccount: "node-exporter",
		ServiceName:    "server-monitoring-node-exporter",
	},
	Cadvisor: ComponentRelease{
		Name:           "cAdvisor",
		Version:        "0.56.2",
		Label:          "v0.56.2",
		IsLTS:          false,
		UpstreamSource: "https://github.com/google/cadvisor/releases/tag/v0.56.2",
		ImageRef:       "ghcr.io/google/cadvisor:v0.56.2@sha256:5534ae91cbf3428998d60428d107cfdd97272d80658534ac6e54d8ce3b0c4d72",
		ImageDigest:    "sha256:5534ae91cbf3428998d60428d107cfdd97272d80658534ac6e54d8ce3b0c4d72",
		ListenAddr:     "127.0.0.1:8080",
		Port:           8080,
		ServiceAccount: "root (container runtime daemon)",
		ServiceName:    "server-monitoring-cadvisor",
	},
	ProcessExporter: ComponentRelease{
		Name:           "Process Exporter",
		Version:        "0.8.7",
		Label:          "v0.8.7",
		IsLTS:          false,
		UpstreamSource: "https://github.com/ncabatoff/process-exporter/releases/download/v0.8.7",
		ChecksumsURL:   "https://github.com/ncabatoff/process-exporter/releases/download/v0.8.7/checksums.txt",
		ListenAddr:     "127.0.0.1:9256",
		Port:           9256,
		ServiceAccount: "process-exporter",
		ServiceName:    "server-monitoring-process-exporter",
	},
	PortViewer: ComponentRelease{
		Name:           "Port Viewer",
		Version:        "0.1.0",
		Label:          "v0.1.0",
		IsLTS:          false,
		UpstreamSource: "local:Port_Viewer",
		ListenAddr:     "127.0.0.1:9257",
		Port:           9257,
		ServiceAccount: "port-viewer",
		ServiceName:    "server-monitoring-port-viewer",
	},
	FSMapper: ComponentRelease{
		Name:           "FS Mapper",
		Version:        "0.1.0",
		Label:          "v0.1.0",
		IsLTS:          false,
		UpstreamSource: "local:FS_Mapper",
		ListenAddr:     "127.0.0.1:9258",
		Port:           9258,
		ServiceAccount: "fs-mapper",
		ServiceName:    "server-monitoring-fs-mapper",
	},
	Prometheus: ComponentRelease{
		Name:           "Prometheus",
		Version:        "3.13.6",
		Label:          "v3.13.6 LTS",
		IsLTS:          true,
		UpstreamSource: "https://github.com/prometheus/prometheus/releases/download/v3.13.6",
		ChecksumsURL:   "https://github.com/prometheus/prometheus/releases/download/v3.13.6/sha256sums.txt",
		ListenAddr:     "127.0.0.1:9090",
		Port:           9090,
		ServiceAccount: "prometheus",
		ServiceName:    "server-monitoring-prometheus",
	},
	RetentionTime: "15d",
}

const (
	DockerProxyServiceName  = "server-monitoring-docker-proxy"
	DockerProxyImageRef     = "gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab"
	DockerProxyImageDigest  = "sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab"
	CadvisorInternalNetwork = "server-monitoring-cadvisor-net"
)

// ArchiveURL returns the pinned upstream tarball URL for a binary release component.
func (r ComponentRelease) ArchiveURL(prefix, arch string) string {
	return fmt.Sprintf("%s/%s-%s.linux-%s.tar.gz", r.UpstreamSource, prefix, r.Version, arch)
}
