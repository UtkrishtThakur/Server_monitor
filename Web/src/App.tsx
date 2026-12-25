import { FormEvent, useCallback, useEffect, useMemo, useRef, useState } from 'react'
import LiveChart, { ChartUnit, RangeSeries } from './components/LiveChart'
import FilesTab from './components/FilesTab'

type Tab = 'overview' | 'ports' | 'containers' | 'files' | 'status' | 'logs'
type TimeWindow = '5m' | '15m' | '1h' | '6h'

interface ContainerEntry {
  name: string
  id: string
  image: string
  cpu_percent: number
  memory_bytes: number
  rx_bytes: number
  tx_bytes: number
  last_seen: number
}

interface TargetStatus {
  job: string
  endpoint: string
  health: string
  last_scrape?: string
  last_error?: string
}

interface PortEntry {
  protocol: string
  address: string
  port: number
  state: string
  pid: string
  process_name: string
  user: string
  executable: string
}

interface MetricCard {
  preset: 'cpu' | 'memory' | 'disk' | 'network' | 'processes'
  label: string
  unit: ChartUnit
  series: RangeSeries[]
}

const LOG_COMPONENTS = [
  '',
  'node-exporter',
  'process-exporter',
  'port-viewer',
  'prometheus',
  'cadvisor',
  'docker-proxy',
  'api',
]

const WINDOWS: TimeWindow[] = ['5m', '15m', '1h', '6h']

function formatHeadline(val: number | undefined, unit: ChartUnit): string {
  if (val === undefined || !Number.isFinite(val)) return '—'
  if (unit === 'percent') return `${val.toFixed(1)}%`
  if (unit === 'bytes_per_sec') {
    if (val >= 1024 * 1024) return `${(val / (1024 * 1024)).toFixed(2)} MB/s`
    if (val >= 1024) return `${(val / 1024).toFixed(1)} KB/s`
    return `${val.toFixed(0)} B/s`
  }
  return val.toFixed(0)
}

export default function App() {
  const [authenticated, setAuthenticated] = useState<boolean | null>(null)
  const [password, setPassword] = useState('')
  const [loginError, setLoginError] = useState('')
  const [tab, setTab] = useState<Tab>('overview')

  const [timeWindow, setTimeWindow] = useState<TimeWindow>('15m')
  const [isLive, setIsLive] = useState(true)

  const [targets, setTargets] = useState<TargetStatus[]>([])
  const [ports, setPorts] = useState<PortEntry[]>([])
  const [unattributed, setUnattributed] = useState(0)
  const [portQuery, setPortQuery] = useState('')
  const [containers, setContainers] = useState<ContainerEntry[]>([])
  const [cadvisorUp, setCadvisorUp] = useState<boolean>(true)
  const [containerQuery, setContainerQuery] = useState('')
  const [metrics, setMetrics] = useState<MetricCard[]>([
    { preset: 'cpu', label: 'CPU Usage', unit: 'percent', series: [] },
    { preset: 'memory', label: 'Memory Usage', unit: 'percent', series: [] },
    { preset: 'disk', label: 'Disk Usage', unit: 'percent', series: [] },
    { preset: 'network', label: 'Network Throughput', unit: 'bytes_per_sec', series: [] },
    { preset: 'processes', label: 'Process Groups', unit: 'count', series: [] },
  ])

  const [logComponent, setLogComponent] = useState('')
  const [logLines, setLogLines] = useState<string[]>([])
  const [logsPaused, setLogsPaused] = useState(false)
  const logEndRef = useRef<HTMLDivElement | null>(null)

  const apiFetch = useCallback(async (url: string, init?: RequestInit) => {
    const resp = await fetch(url, { credentials: 'include', ...init })
    if (resp.status === 401) {
      setAuthenticated(false)
      throw new Error('unauthorized')
    }
    return resp
  }, [])

  const loadStatusAndPorts = useCallback(async () => {
    try {
      const [statusRes, portsRes] = await Promise.all([
        apiFetch('/api/v1/status'),
        apiFetch('/api/v1/ports'),
      ])
      if (statusRes.ok) {
        const s = (await statusRes.json()) as { targets: TargetStatus[] }
        setTargets(s.targets ?? [])
      }
      if (portsRes.ok) {
        const p = (await portsRes.json()) as {
          ports: PortEntry[]
          unattributed_sockets: number
        }
        setPorts(p.ports ?? [])
        setUnattributed(p.unattributed_sockets ?? 0)
      }
      setAuthenticated(true)
    } catch {
      // 401 switches to Login Gate
    }
  }, [apiFetch])

  const loadRangeMetrics = useCallback(async () => {
    const presets: MetricCard['preset'][] = ['cpu', 'memory', 'disk', 'network', 'processes']
    const settled = await Promise.allSettled(
      presets.map(async (preset) => {
        const r = await apiFetch(`/api/v1/metrics/range?q=${preset}&window=${timeWindow}`)
        if (!r.ok) {
          throw new Error(`${preset} HTTP ${r.status}`)
        }
        const data = (await r.json()) as { series?: RangeSeries[] }
        return { preset, series: Array.isArray(data.series) ? data.series : [] }
      }),
    )
    const succeeded = new Map<MetricCard['preset'], RangeSeries[]>()
    for (const item of settled) {
      if (item.status === 'fulfilled') {
        succeeded.set(item.value.preset, item.value.series)
      }
    }
    if (succeeded.size > 0) {
      setMetrics((prev) =>
        prev.map((card) =>
          succeeded.has(card.preset) ? { ...card, series: succeeded.get(card.preset)! } : card,
        ),
      )
    }
  }, [apiFetch, timeWindow])

  const loadContainers = useCallback(async () => {
    try {
      const resp = await apiFetch('/api/v1/containers')
      if (!resp.ok) return
      const data = (await resp.json()) as {
        cadvisor_up: boolean
        containers: ContainerEntry[]
      }
      setCadvisorUp(Boolean(data.cadvisor_up))
      setContainers(data.containers ?? [])
    } catch {
      // 401 switches to Login Gate
    }
  }, [apiFetch])

  useEffect(() => {
    if (!authenticated || tab !== 'containers') return
    void loadContainers()
    const id = window.setInterval(() => {
      void loadContainers()
    }, 10000)
    return () => window.clearInterval(id)
  }, [authenticated, tab, loadContainers])

  useEffect(() => {
    void loadStatusAndPorts()
  }, [loadStatusAndPorts])

  useEffect(() => {
    if (!authenticated || tab !== 'overview') return
    void loadRangeMetrics()
    if (!isLive) return
    const pollMs = timeWindow === '5m' || timeWindow === '15m' ? 3000 : 5000
    const id = window.setInterval(() => {
      void loadRangeMetrics()
    }, pollMs)
    return () => window.clearInterval(id)
  }, [authenticated, tab, isLive, timeWindow, loadRangeMetrics])

  useEffect(() => {
    if (!authenticated) return
    const id = window.setInterval(() => {
      void loadStatusAndPorts()
    }, 15000)
    return () => window.clearInterval(id)
  }, [authenticated, loadStatusAndPorts])

  useEffect(() => {
    if (!authenticated || tab !== 'logs' || logsPaused) return
    const qs = logComponent ? `?component=${encodeURIComponent(logComponent)}` : ''
    const es = new EventSource(`/api/v1/logs/stream${qs}`, { withCredentials: true })
    es.onmessage = (ev) => {
      setLogLines((prev) => [...prev.slice(-499), ev.data])
    }
    es.onerror = () => {
      es.close()
    }
    return () => es.close()
  }, [authenticated, tab, logComponent, logsPaused])

  useEffect(() => {
    if (!logsPaused) {
      logEndRef.current?.scrollIntoView({ behavior: 'smooth' })
    }
  }, [logLines, logsPaused])

  const handleLogin = async (e: FormEvent) => {
    e.preventDefault()
    setLoginError('')
    const resp = await fetch('/api/v1/auth/login', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      credentials: 'include',
      body: JSON.stringify({ password }),
    })
    if (!resp.ok) {
      setLoginError('Invalid password.')
      return
    }
    setPassword('')
    setAuthenticated(true)
    void loadStatusAndPorts()
  }

  const handleLogout = async () => {
    await fetch('/api/v1/auth/logout', { method: 'POST', credentials: 'include' })
    setAuthenticated(false)
    setLogLines([])
  }

  const filteredPorts = useMemo(() => {
    const q = portQuery.trim().toLowerCase()
    if (!q) return ports
    return ports.filter((p) =>
      [p.protocol, p.address, String(p.port), p.state, p.pid, p.process_name, p.user, p.executable]
        .join(' ')
        .toLowerCase()
        .includes(q),
    )
  }, [ports, portQuery])

  const filteredContainers = useMemo(() => {
    const q = containerQuery.trim().toLowerCase()
    if (!q) return containers
    return containers.filter((c) => [c.name, c.image, c.id].join(' ').toLowerCase().includes(q))
  }, [containers, containerQuery])

  const formatBytes = (b: number) => {
    if (!Number.isFinite(b) || b <= 0) return '0 B'
    if (b >= 1024 * 1024 * 1024) return `${(b / (1024 * 1024 * 1024)).toFixed(2)} GiB`
    if (b >= 1024 * 1024) return `${(b / (1024 * 1024)).toFixed(1)} MiB`
    if (b >= 1024) return `${(b / 1024).toFixed(1)} KiB`
    return `${b.toFixed(0)} B`
  }

  if (authenticated === null) {
    return (
      <div className="min-h-screen flex items-center justify-center bg-[#F8F7F4] text-[#243B53] text-sm">
        Checking session…
      </div>
    )
  }

  if (!authenticated) {
    return (
      <div className="min-h-screen flex items-center justify-center bg-[#F8F7F4] px-4">
        <form
          onSubmit={handleLogin}
          className="w-full max-w-sm bg-[#FFFFFF] border border-[#E5E3DC] rounded-lg p-8 shadow-sm"
        >
          <p className="text-xs uppercase tracking-[0.18em] text-[#243B53] mb-2">
            Server Monitoring
          </p>
          <h1 className="text-2xl font-semibold tracking-tight text-[#161616] mb-6">
            Sign in
          </h1>
          <label className="block text-sm text-[#243B53] mb-2" htmlFor="password">
            Admin password
          </label>
          <input
            id="password"
            type="password"
            required
            autoFocus
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            className="w-full rounded-md border border-[#D4D1C7] px-3 py-2 text-sm text-[#161616] focus:outline-none focus:ring-2 focus:ring-[#1E3A5F]"
          />
          {loginError && (
            <p className="mt-2 text-xs text-red-700" role="alert">
              {loginError}
            </p>
          )}
          <button
            type="submit"
            className="mt-6 w-full rounded-md bg-[#1E3A5F] hover:bg-[#243B53] text-white text-sm font-medium py-2 transition-colors"
          >
            Continue
          </button>
        </form>
      </div>
    )
  }

  const upCount = targets.filter((t) => t.health === 'up').length

  return (
    <div className="min-h-screen bg-[#F8F7F4] text-[#161616]">
      <header className="bg-[#FFFFFF] border-b border-[#E5E3DC]">
        <div className="max-w-6xl mx-auto px-6 py-4 flex items-center justify-between gap-4">
          <div>
            <p className="text-[11px] uppercase tracking-[0.18em] text-[#243B53]">
              Control Plane
            </p>
            <h1 className="text-xl font-semibold tracking-tight">Server Monitoring</h1>
          </div>
          <nav className="flex items-center gap-1">
            {(['overview', 'ports', 'containers', 'files', 'status', 'logs'] as Tab[]).map((item) => (
              <button
                key={item}
                onClick={() => setTab(item)}
                className={`px-3 py-1.5 rounded-md text-sm capitalize transition-colors ${
                  tab === item
                    ? 'bg-[#1E3A5F] text-white'
                    : 'text-[#243B53] hover:bg-[#EFECE6]'
                }`}
              >
                {item}
              </button>
            ))}
          </nav>
          <button
            onClick={handleLogout}
            className="text-sm text-[#243B53] hover:text-[#161616] border border-[#D4D1C7] rounded-md px-3 py-1.5"
          >
            Logout
          </button>
        </div>
      </header>

      <main className="max-w-6xl mx-auto px-6 py-8 space-y-6">
        {tab === 'overview' && (
          <>
            <section className="flex flex-wrap items-center justify-between gap-4 bg-[#FFFFFF] border border-[#E5E3DC] rounded-lg px-5 py-3">
              <div className="flex flex-wrap items-center gap-3">
                <span className="text-xs uppercase tracking-wider text-[#243B53]">Exporters</span>
                <span className="text-sm font-semibold tabular-nums">
                  {upCount} / {targets.length}
                </span>
                <div className="flex flex-wrap gap-1.5">
                  {targets.map((t) => (
                    <span
                      key={t.job}
                      className={`text-xs px-2 py-0.5 rounded-full border ${
                        t.health === 'up'
                          ? 'bg-emerald-50 text-emerald-800 border-emerald-200'
                          : 'bg-red-50 text-red-800 border-red-200'
                      }`}
                    >
                      {t.job}
                    </span>
                  ))}
                </div>
              </div>

              <div className="flex items-center gap-2">
                <div className="flex rounded-md border border-[#D4D1C7] overflow-hidden">
                  {WINDOWS.map((w) => (
                    <button
                      key={w}
                      onClick={() => setTimeWindow(w)}
                      className={`px-2.5 py-1 text-xs font-medium tabular-nums transition-colors ${
                        timeWindow === w
                          ? 'bg-[#1E3A5F] text-white'
                          : 'bg-[#FFFFFF] text-[#243B53] hover:bg-[#EFECE6]'
                      }`}
                    >
                      {w}
                    </button>
                  ))}
                </div>
                <button
                  onClick={() => setIsLive((l) => !l)}
                  className="inline-flex items-center gap-2 rounded-md border border-[#D4D1C7] px-3 py-1 text-xs font-medium text-[#243B53] hover:bg-[#EFECE6]"
                >
                  <span
                    className={`inline-block w-2 h-2 rounded-full ${
                      isLive ? 'bg-emerald-500 animate-pulse' : 'bg-[#9CA3AF]'
                    }`}
                  />
                  {isLive ? 'Live' : 'Paused'}
                </button>
              </div>
            </section>

            <section className="grid grid-cols-1 lg:grid-cols-2 gap-4">
              {metrics.map((card) => {
                const firstSeries = card.series[0]
                const latestVal =
                  firstSeries && firstSeries.points.length > 0
                    ? firstSeries.points[firstSeries.points.length - 1][1]
                    : undefined
                return (
                  <div
                    key={card.preset}
                    className={`bg-[#FFFFFF] border border-[#E5E3DC] rounded-lg p-5 ${
                      card.preset === 'processes' ? 'lg:col-span-2' : ''
                    }`}
                  >
                    <div className="flex items-baseline justify-between mb-2">
                      <div>
                        <p className="text-xs uppercase tracking-wider text-[#243B53]">
                          {card.label}
                        </p>
                        <p className="mt-1 text-2xl font-semibold tabular-nums">
                          {formatHeadline(latestVal, card.unit)}
                        </p>
                      </div>
                      <span className="text-xs text-[#6B7280] tabular-nums">
                        {card.series.length} series
                      </span>
                    </div>
                    <LiveChart series={card.series} unit={card.unit} height={156} />
                  </div>
                )
              })}
            </section>
          </>
        )}

        {tab === 'ports' && (
          <section className="space-y-4">
            {unattributed > 0 && (
              <div className="bg-amber-50 border border-amber-200 text-amber-900 rounded-lg px-4 py-3 text-sm">
                <strong className="tabular-nums">{unattributed}</strong> socket(s) could not be
                attributed to a host process (shown as <code>unknown</code>). Host-wide attribution
                requires <code>CAP_DAC_READ_SEARCH</code> and <code>CAP_SYS_PTRACE</code>.
              </div>
            )}
            <div className="bg-[#FFFFFF] border border-[#E5E3DC] rounded-lg overflow-hidden">
              <div className="px-5 py-4 border-b border-[#E5E3DC] flex items-center justify-between gap-4">
                <h2 className="text-base font-semibold">
                  Active Ports <span className="text-[#6B7280] tabular-nums">({filteredPorts.length})</span>
                </h2>
                <input
                  type="search"
                  placeholder="Filter by port, process, user, address…"
                  value={portQuery}
                  onChange={(e) => setPortQuery(e.target.value)}
                  className="w-72 max-w-full rounded-md border border-[#D4D1C7] px-3 py-1.5 text-sm focus:outline-none focus:ring-2 focus:ring-[#1E3A5F]"
                />
              </div>
              <div className="overflow-x-auto">
                <table className="w-full text-sm text-left">
                  <thead className="bg-[#F8F7F4] text-[#243B53] text-xs uppercase tracking-wider">
                    <tr>
                      <th className="px-4 py-2.5">Proto</th>
                      <th className="px-4 py-2.5">Address</th>
                      <th className="px-4 py-2.5">Port</th>
                      <th className="px-4 py-2.5">State</th>
                      <th className="px-4 py-2.5">PID</th>
                      <th className="px-4 py-2.5">Process</th>
                      <th className="px-4 py-2.5">User</th>
                      <th className="px-4 py-2.5">Executable</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[#EFECE6] tabular-nums">
                    {filteredPorts.map((p, idx) => (
                      <tr key={`${p.protocol}-${p.address}-${p.port}-${p.pid}-${idx}`}>
                        <td className="px-4 py-2 uppercase">{p.protocol}</td>
                        <td className="px-4 py-2 font-mono text-xs">{p.address}</td>
                        <td className="px-4 py-2 font-semibold">{p.port}</td>
                        <td className="px-4 py-2">{p.state}</td>
                        <td className="px-4 py-2">{p.pid}</td>
                        <td className="px-4 py-2">{p.process_name}</td>
                        <td className="px-4 py-2">{p.user}</td>
                        <td className="px-4 py-2 font-mono text-xs text-[#4B5563]">{p.executable}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          </section>
        )}

        {tab === 'containers' && (
          <section className="space-y-4">
            {!cadvisorUp ? (
              <div className="bg-[#FFFFFF] border border-[#E5E3DC] rounded-lg px-5 py-6 text-sm text-[#243B53]">
                <p className="font-semibold text-[#161616] mb-1">cAdvisor is not enabled or not reporting yet.</p>
                <p>
                  Start the optional container monitoring profile with{' '}
                  <code className="bg-[#F8F7F4] px-1.5 py-0.5 rounded border border-[#E5E3DC]">
                    docker compose --profile cadvisor up -d
                  </code>
                  .
                </p>
              </div>
            ) : (
              <div className="bg-[#FFFFFF] border border-[#E5E3DC] rounded-lg overflow-hidden">
                <div className="px-5 py-4 border-b border-[#E5E3DC] flex items-center justify-between gap-4">
                  <h2 className="text-base font-semibold">
                    Containers <span className="text-[#6B7280] tabular-nums">({filteredContainers.length})</span>
                  </h2>
                  <input
                    type="search"
                    placeholder="Filter by name or image…"
                    value={containerQuery}
                    onChange={(e) => setContainerQuery(e.target.value)}
                    className="w-72 max-w-full rounded-md border border-[#D4D1C7] px-3 py-1.5 text-sm focus:outline-none focus:ring-2 focus:ring-[#1E3A5F]"
                  />
                </div>
                <div className="overflow-x-auto">
                  <table className="w-full text-sm text-left">
                    <thead className="bg-[#F8F7F4] text-[#243B53] text-xs uppercase tracking-wider">
                      <tr>
                        <th className="px-4 py-2.5">Name</th>
                        <th className="px-4 py-2.5">Image</th>
                        <th className="px-4 py-2.5">CPU %</th>
                        <th className="px-4 py-2.5">Memory</th>
                        <th className="px-4 py-2.5">Network RX</th>
                        <th className="px-4 py-2.5">Network TX</th>
                        <th className="px-4 py-2.5">Last Seen</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-[#EFECE6] tabular-nums">
                      {filteredContainers.map((c) => (
                        <tr key={c.name}>
                          <td className="px-4 py-2.5 font-medium">{c.name}</td>
                          <td className="px-4 py-2.5 font-mono text-xs text-[#4B5563]">{c.image || '—'}</td>
                          <td className="px-4 py-2.5">{c.cpu_percent.toFixed(2)}%</td>
                          <td className="px-4 py-2.5">{formatBytes(c.memory_bytes)}</td>
                          <td className="px-4 py-2.5">{formatBytes(c.rx_bytes)}</td>
                          <td className="px-4 py-2.5">{formatBytes(c.tx_bytes)}</td>
                          <td className="px-4 py-2.5 text-xs">
                            {c.last_seen > 0 ? new Date(c.last_seen * 1000).toLocaleTimeString([], { hour12: false }) : '—'}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>
            )}
          </section>
        )}

        {tab === 'files' && <FilesTab apiFetch={apiFetch} />}

        {tab === 'status' && (
          <section className="bg-[#FFFFFF] border border-[#E5E3DC] rounded-lg overflow-hidden">
            <div className="px-5 py-4 border-b border-[#E5E3DC]">
              <h2 className="text-base font-semibold">Exporter Scrape Targets</h2>
            </div>
            <div className="overflow-x-auto">
              <table className="w-full text-sm text-left">
                <thead className="bg-[#F8F7F4] text-[#243B53] text-xs uppercase tracking-wider">
                  <tr>
                    <th className="px-4 py-2.5">Job</th>
                    <th className="px-4 py-2.5">Endpoint</th>
                    <th className="px-4 py-2.5">Health</th>
                    <th className="px-4 py-2.5">Last Scrape</th>
                    <th className="px-4 py-2.5">Error</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#EFECE6] tabular-nums">
                  {targets.map((t) => (
                    <tr key={t.job}>
                      <td className="px-4 py-2.5 font-medium">{t.job}</td>
                      <td className="px-4 py-2.5 font-mono text-xs">{t.endpoint}</td>
                      <td className="px-4 py-2.5">
                        <span
                          className={`text-xs px-2 py-0.5 rounded-full border ${
                            t.health === 'up'
                              ? 'bg-emerald-50 text-emerald-800 border-emerald-200'
                              : 'bg-red-50 text-red-800 border-red-200'
                          }`}
                        >
                          {t.health}
                        </span>
                      </td>
                      <td className="px-4 py-2.5 text-xs">{t.last_scrape || '—'}</td>
                      <td className="px-4 py-2.5 text-xs text-red-700">{t.last_error || '—'}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </section>
        )}

        {tab === 'logs' && (
          <section className="bg-[#FFFFFF] border border-[#E5E3DC] rounded-lg overflow-hidden">
            <div className="px-5 py-4 border-b border-[#E5E3DC] flex flex-wrap items-center justify-between gap-3">
              <div className="flex items-center gap-3">
                <h2 className="text-base font-semibold">Live Logs</h2>
                <select
                  value={logComponent}
                  onChange={(e) => {
                    setLogLines([])
                    setLogComponent(e.target.value)
                  }}
                  className="rounded-md border border-[#D4D1C7] px-2.5 py-1 text-sm"
                >
                  {LOG_COMPONENTS.map((c) => (
                    <option key={c || 'all'} value={c}>
                      {c || 'All components'}
                    </option>
                  ))}
                </select>
              </div>
              <div className="flex items-center gap-2">
                <button
                  onClick={() => setLogsPaused((p) => !p)}
                  className="rounded-md border border-[#D4D1C7] px-3 py-1 text-sm text-[#243B53]"
                >
                  {logsPaused ? 'Resume' : 'Pause'}
                </button>
                <button
                  onClick={() => setLogLines([])}
                  className="rounded-md border border-[#D4D1C7] px-3 py-1 text-sm text-[#243B53]"
                >
                  Clear
                </button>
              </div>
            </div>
            <div className="bg-[#161616] text-[#F8F7F4] font-mono text-xs p-4 h-[28rem] overflow-y-auto space-y-1">
              {logLines.length === 0 ? (
                <p className="text-[#9CA3AF]">
                  Waiting for journald stream… (note: containerized API without journalctl shows no lines)
                </p>
              ) : (
                logLines.map((line, i) => <div key={i}>{line}</div>)
              )}
              <div ref={logEndRef} />
            </div>
          </section>
        )}
      </main>
    </div>
  )
}
