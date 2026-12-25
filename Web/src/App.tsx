import { FormEvent, useCallback, useEffect, useMemo, useRef, useState } from 'react'
import LiveChart, { ChartUnit, RangeSeries } from './components/LiveChart'
import NetworkGauge from './components/NetworkGauge'
import FilesTab from './components/FilesTab'

type Tab = 'overview' | 'ports' | 'containers' | 'files' | 'status' | 'logs'
type TimeWindow = '5m' | '15m' | '1h' | '6h'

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

interface MetricCard {
  preset: 'cpu' | 'memory' | 'disk' | 'network' | 'processes'
  label: string
  unit: ChartUnit
  accent: string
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

function formatBytes(b: number): string {
  if (!Number.isFinite(b) || b <= 0) return '0 B'
  if (b >= 1024 ** 3) return `${(b / 1024 ** 3).toFixed(2)} GiB`
  if (b >= 1024 ** 2) return `${(b / 1024 ** 2).toFixed(1)} MiB`
  if (b >= 1024) return `${(b / 1024).toFixed(1)} KiB`
  return `${b.toFixed(0)} B`
}

function computeDelta(card: MetricCard): { text: string; positive: boolean } | null {
  const s = card.series[0]
  if (!s || s.points.length < 2) return null
  const last = s.points[s.points.length - 1][1]
  const prev = s.points[s.points.length - 2][1]
  const diff = last - prev
  if (!Number.isFinite(diff)) return null
  const sign = diff >= 0 ? '+' : ''
  if (card.unit === 'percent') {
    return { text: `${sign}${diff.toFixed(1)}%`, positive: diff >= 0 }
  }
  return { text: `${sign}${diff.toFixed(0)}`, positive: diff >= 0 }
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
  const [containerView, setContainerView] = useState<'grid' | 'table'>('grid')

  const [metrics, setMetrics] = useState<MetricCard[]>([
    { preset: 'cpu', label: 'CPU Usage', unit: 'percent', accent: '#22D3EE', series: [] },
    { preset: 'memory', label: 'Memory Usage', unit: 'percent', accent: '#A78BFA', series: [] },
    { preset: 'disk', label: 'Disk Usage', unit: 'percent', accent: '#F59E0B', series: [] },
    { preset: 'network', label: 'Network Throughput', unit: 'bytes_per_sec', accent: '#22D3EE', series: [] },
    { preset: 'processes', label: 'Process Groups', unit: 'count', accent: '#10B981', series: [] },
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
        if (!r.ok) throw new Error(`${preset} HTTP ${r.status}`)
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
    void loadStatusAndPorts()
  }, [loadStatusAndPorts])

  useEffect(() => {
    if (!authenticated || tab !== 'overview') return
    void loadRangeMetrics()
    if (!isLive) return
    const pollMs = timeWindow === '5m' || timeWindow === '15m' ? 3000 : 5000
    const id = window.setInterval(() => void loadRangeMetrics(), pollMs)
    return () => window.clearInterval(id)
  }, [authenticated, tab, isLive, timeWindow, loadRangeMetrics])

  useEffect(() => {
    if (!authenticated || tab !== 'containers') return
    void loadContainers()
    const id = window.setInterval(() => void loadContainers(), 10000)
    return () => window.clearInterval(id)
  }, [authenticated, tab, loadContainers])

  useEffect(() => {
    if (!authenticated) return
    const id = window.setInterval(() => void loadStatusAndPorts(), 15000)
    return () => window.clearInterval(id)
  }, [authenticated, loadStatusAndPorts])

  useEffect(() => {
    if (!authenticated || tab !== 'logs' || logsPaused) return
    const qs = logComponent ? `?component=${encodeURIComponent(logComponent)}` : ''
    const es = new EventSource(`/api/v1/logs/stream${qs}`, { withCredentials: true })
    es.onmessage = (ev) => {
      setLogLines((prev) => [...prev.slice(-499), ev.data])
    }
    es.onerror = () => es.close()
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

  if (authenticated === null) {
    return (
      <div className="min-h-screen flex items-center justify-center bg-[#090B10] text-[#94A3B8] font-mono text-sm">
        Initializing telemetry link…
      </div>
    )
  }

  if (!authenticated) {
    return (
      <div className="min-h-screen flex items-center justify-center bg-[#090B10] px-4">
        <form
          onSubmit={handleLogin}
          className="cockpit-card w-full max-w-sm rounded-xl p-8 shadow-2xl"
        >
          <div className="flex items-center gap-2 mb-2">
            <span className="inline-block w-2 h-2 rounded-full bg-[#22D3EE] shadow-[0_0_8px_#22D3EE]" />
            <p className="text-[11px] font-mono uppercase tracking-[0.2em] text-[#22D3EE]">
              Telemetry Cockpit
            </p>
          </div>
          <h1 className="text-2xl font-semibold tracking-tight text-[#F1F5F9] mb-6">
            Server Monitoring
          </h1>
          <label className="block text-xs font-mono uppercase tracking-wider text-[#94A3B8] mb-2" htmlFor="password">
            Admin Password
          </label>
          <input
            id="password"
            type="password"
            required
            autoFocus
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            className="w-full rounded-md bg-[#090B10] border border-[#1E293B] px-3 py-2 text-sm font-mono text-[#F1F5F9] focus:outline-none focus:border-[#22D3EE]"
          />
          {loginError && (
            <p className="mt-2 text-xs font-mono text-[#F43F5E]" role="alert">
              {loginError}
            </p>
          )}
          <button
            type="submit"
            className="mt-6 w-full rounded-md bg-[#22D3EE] hover:bg-[#06B6D4] text-[#090B10] text-sm font-semibold py-2 transition-colors shadow-[0_0_20px_-6px_rgba(34,211,238,0.6)]"
          >
            Authenticate
          </button>
        </form>
      </div>
    )
  }

  const upCount = targets.filter((t) => t.health === 'up').length

  return (
    <div className="min-h-screen bg-[#090B10] text-[#F1F5F9]">
      <header className="sticky top-0 z-20 bg-[#090B10]/90 backdrop-blur border-b border-[#1E293B]">
        <div className="max-w-7xl mx-auto px-5 py-3 flex flex-wrap items-center justify-between gap-4">
          <div className="flex items-center gap-3">
            <span className="inline-block w-2.5 h-2.5 rounded-full bg-[#10B981] shadow-[0_0_10px_#10B981] animate-pulse" />
            <div>
              <p className="text-[10px] font-mono uppercase tracking-[0.2em] text-[#22D3EE]">
                Telemetry Cockpit
              </p>
              <h1 className="text-base font-semibold tracking-tight leading-tight">
                Server Monitoring
              </h1>
            </div>
          </div>

          <nav className="flex items-center gap-1 bg-[#111621] border border-[#1E293B] rounded-lg p-1">
            {(['overview', 'ports', 'containers', 'files', 'status', 'logs'] as Tab[]).map((item) => (
              <button
                key={item}
                onClick={() => setTab(item)}
                className={`px-3 py-1 rounded-md text-xs font-mono uppercase tracking-wider transition-all ${
                  tab === item
                    ? 'bg-[#22D3EE]/15 text-[#22D3EE] border border-[#22D3EE]/40 shadow-[0_0_12px_-4px_rgba(34,211,238,0.6)]'
                    : 'text-[#94A3B8] hover:text-[#F1F5F9] border border-transparent'
                }`}
              >
                {item}
              </button>
            ))}
          </nav>

          <button
            onClick={handleLogout}
            className="text-xs font-mono uppercase tracking-wider text-[#94A3B8] hover:text-[#F43F5E] border border-[#1E293B] hover:border-[#F43F5E]/40 rounded-md px-3 py-1.5 transition-colors"
          >
            Logout
          </button>
        </div>
      </header>

      <main className="max-w-7xl mx-auto px-5 py-6 space-y-5">
        {tab === 'overview' && (
          <>
            <section className="cockpit-card rounded-xl px-5 py-3 flex flex-wrap items-center justify-between gap-4">
              <div className="flex flex-wrap items-center gap-3">
                <span className="text-[11px] font-mono uppercase tracking-[0.16em] text-[#94A3B8]">
                  Exporters
                </span>
                <span className="text-sm font-mono font-bold tabular-nums text-[#10B981]">
                  {upCount} / {targets.length}
                </span>
                <div className="flex flex-wrap gap-1.5">
                  {targets.map((t) => (
                    <span
                      key={t.job}
                      className={`text-[11px] font-mono px-2 py-0.5 rounded-full border ${
                        t.health === 'up'
                          ? 'bg-[#10B981]/10 text-[#10B981] border-[#10B981]/30'
                          : 'bg-[#F43F5E]/10 text-[#F43F5E] border-[#F43F5E]/30'
                      }`}
                    >
                      {t.job}
                    </span>
                  ))}
                </div>
              </div>

              <div className="flex items-center gap-2">
                <div className="flex rounded-md border border-[#1E293B] overflow-hidden bg-[#090B10]">
                  {WINDOWS.map((w) => (
                    <button
                      key={w}
                      onClick={() => setTimeWindow(w)}
                      className={`px-2.5 py-1 text-xs font-mono tabular-nums transition-colors ${
                        timeWindow === w
                          ? 'bg-[#22D3EE]/20 text-[#22D3EE]'
                          : 'text-[#94A3B8] hover:text-[#F1F5F9]'
                      }`}
                    >
                      {w}
                    </button>
                  ))}
                </div>
                <button
                  onClick={() => setIsLive((l) => !l)}
                  className="inline-flex items-center gap-2 rounded-md border border-[#1E293B] bg-[#090B10] px-3 py-1 text-xs font-mono text-[#F1F5F9] hover:border-[#334155]"
                >
                  <span
                    className={`inline-block w-2 h-2 rounded-full ${
                      isLive ? 'bg-[#10B981] animate-pulse shadow-[0_0_8px_#10B981]' : 'bg-[#64748B]'
                    }`}
                  />
                  {isLive ? 'LIVE' : 'PAUSED'}
                </button>
              </div>
            </section>

            <section className="grid grid-cols-1 lg:grid-cols-2 gap-4">
              {metrics.map((card) => {
                if (card.preset === 'network') {
                  return (
                    <div key={card.preset} className="cockpit-card rounded-xl p-5">
                      <div className="flex items-center justify-between mb-1">
                        <p className="text-[11px] font-mono uppercase tracking-[0.16em] text-[#94A3B8]">
                          {card.label}
                        </p>
                        <span className="text-[11px] font-mono text-[#64748B] tabular-nums">
                          {card.series.length} series
                        </span>
                      </div>
                      <NetworkGauge series={card.series} />
                    </div>
                  )
                }

                const firstSeries = card.series[0]
                const latestVal =
                  firstSeries && firstSeries.points.length > 0
                    ? firstSeries.points[firstSeries.points.length - 1][1]
                    : undefined
                const delta = computeDelta(card)

                return (
                  <div
                    key={card.preset}
                    className={`cockpit-card rounded-xl p-5 ${
                      card.preset === 'processes' ? 'lg:col-span-2' : ''
                    }`}
                  >
                    <div className="flex items-baseline justify-between mb-2">
                      <div>
                        <p className="text-[11px] font-mono uppercase tracking-[0.16em] text-[#94A3B8]">
                          {card.label}
                        </p>
                        <div className="mt-1 flex items-baseline gap-2.5">
                          <span
                            className="text-2xl font-mono font-bold tabular-nums"
                            style={{ color: card.accent }}
                          >
                            {formatHeadline(latestVal, card.unit)}
                          </span>
                          {delta && (
                            <span
                              className={`text-xs font-mono tabular-nums px-1.5 py-0.5 rounded ${
                                delta.positive
                                  ? 'bg-[#10B981]/10 text-[#10B981]'
                                  : 'bg-[#F43F5E]/10 text-[#F43F5E]'
                              }`}
                            >
                              {delta.text}
                            </span>
                          )}
                        </div>
                      </div>
                      <span className="text-[11px] font-mono text-[#64748B] tabular-nums">
                        {card.series.length} series
                      </span>
                    </div>
                    <LiveChart series={card.series} unit={card.unit} accent={card.accent} height={156} />
                  </div>
                )
              })}
            </section>
          </>
        )}

        {tab === 'ports' && (
          <section className="space-y-4">
            {unattributed > 0 && (
              <div className="bg-[#F59E0B]/10 border border-[#F59E0B]/30 text-[#FCD34D] rounded-xl px-4 py-3 text-xs font-mono">
                <strong className="tabular-nums">{unattributed}</strong> socket(s) could not be
                attributed to a host process (shown as <code>unknown</code>).
              </div>
            )}
            <div className="cockpit-card rounded-xl overflow-hidden">
              <div className="px-5 py-3.5 border-b border-[#1E293B] flex flex-wrap items-center justify-between gap-4">
                <h2 className="text-sm font-mono uppercase tracking-[0.14em] text-[#F1F5F9]">
                  Active Ports <span className="text-[#22D3EE] tabular-nums">({filteredPorts.length})</span>
                </h2>
                <input
                  type="search"
                  placeholder="Filter by port, process, user, address…"
                  value={portQuery}
                  onChange={(e) => setPortQuery(e.target.value)}
                  className="w-72 max-w-full rounded-md bg-[#090B10] border border-[#1E293B] px-3 py-1.5 text-xs font-mono text-[#F1F5F9] placeholder-[#64748B] focus:outline-none focus:border-[#22D3EE]"
                />
              </div>
              <div className="overflow-x-auto">
                <table className="w-full text-xs font-mono text-left">
                  <thead className="bg-[#090B10] text-[#94A3B8] uppercase tracking-wider">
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
                  <tbody className="divide-y divide-[#1E293B]/60 tabular-nums">
                    {filteredPorts.map((p, idx) => (
                      <tr key={`${p.protocol}-${p.address}-${p.port}-${p.pid}-${idx}`} className="hover:bg-[#1E293B]/30">
                        <td className="px-4 py-2 uppercase text-[#A78BFA]">{p.protocol}</td>
                        <td className="px-4 py-2 text-[#CBD5E1]">{p.address}</td>
                        <td className="px-4 py-2 font-bold text-[#22D3EE]">{p.port}</td>
                        <td className="px-4 py-2">
                          <span className="px-2 py-0.5 rounded-full text-[10px] bg-[#10B981]/10 text-[#10B981] border border-[#10B981]/30">
                            {p.state}
                          </span>
                        </td>
                        <td className="px-4 py-2 text-[#F1F5F9]">{p.pid}</td>
                        <td className="px-4 py-2 text-[#F1F5F9]">{p.process_name}</td>
                        <td className="px-4 py-2 text-[#94A3B8]">{p.user}</td>
                        <td className="px-4 py-2 text-[#64748B] truncate max-w-xs">{p.executable}</td>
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
              <div className="cockpit-card rounded-xl px-5 py-6 text-sm text-[#94A3B8]">
                <p className="font-semibold text-[#F1F5F9] mb-1">cAdvisor is not enabled or not reporting yet.</p>
                <p>
                  Start the optional profile with{' '}
                  <code className="bg-[#090B10] px-1.5 py-0.5 rounded border border-[#1E293B] text-[#22D3EE]">
                    docker compose --profile cadvisor up -d
                  </code>
                </p>
              </div>
            ) : (
              <>
                <div className="cockpit-card rounded-xl px-5 py-3.5 flex flex-wrap items-center justify-between gap-4">
                  <h2 className="text-sm font-mono uppercase tracking-[0.14em] text-[#F1F5F9]">
                    Containers <span className="text-[#22D3EE] tabular-nums">({filteredContainers.length})</span>
                  </h2>
                  <div className="flex items-center gap-2">
                    <input
                      type="search"
                      placeholder="Filter by name or image…"
                      value={containerQuery}
                      onChange={(e) => setContainerQuery(e.target.value)}
                      className="w-64 max-w-full rounded-md bg-[#090B10] border border-[#1E293B] px-3 py-1.5 text-xs font-mono text-[#F1F5F9] placeholder-[#64748B] focus:outline-none focus:border-[#22D3EE]"
                    />
                    <div className="flex rounded-md border border-[#1E293B] overflow-hidden bg-[#090B10]">
                      <button
                        onClick={() => setContainerView('grid')}
                        className={`px-2.5 py-1 text-xs font-mono ${containerView === 'grid' ? 'bg-[#22D3EE]/20 text-[#22D3EE]' : 'text-[#94A3B8]'}`}
                      >
                        Grid
                      </button>
                      <button
                        onClick={() => setContainerView('table')}
                        className={`px-2.5 py-1 text-xs font-mono ${containerView === 'table' ? 'bg-[#22D3EE]/20 text-[#22D3EE]' : 'text-[#94A3B8]'}`}
                      >
                        Table
                      </button>
                    </div>
                  </div>
                </div>

                {containerView === 'grid' ? (
                  <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
                    {filteredContainers.map((c) => {
                      const cpuPct = Math.min(100, Math.max(0, c.cpu_percent))
                      const cpuColor = cpuPct >= 75 ? '#F43F5E' : cpuPct >= 40 ? '#F59E0B' : '#22D3EE'
                      const memMB = c.memory_bytes / (1024 * 1024)
                      const memPct = Math.min(100, (memMB / 1024) * 100)
                      return (
                        <div key={c.name} className="cockpit-card rounded-xl p-4 space-y-3 hover:-translate-y-0.5">
                          <div className="flex items-start justify-between gap-2">
                            <div className="min-w-0">
                              <div className="flex items-center gap-2">
                                <span className="inline-block w-2 h-2 rounded-full bg-[#10B981] shadow-[0_0_8px_#10B981] shrink-0" />
                                <p className="font-mono text-sm font-semibold text-[#F1F5F9] truncate">
                                  {c.name}
                                </p>
                              </div>
                              <p className="mt-1 inline-block text-[10px] font-mono text-[#94A3B8] bg-[#090B10] border border-[#1E293B] rounded px-1.5 py-0.5 truncate max-w-full">
                                {c.image || 'containerd-scope'}
                              </p>
                            </div>
                          </div>

                          <div className="space-y-2 font-mono text-xs tabular-nums">
                            <div>
                              <div className="flex justify-between mb-1">
                                <span className="text-[#94A3B8]">CPU</span>
                                <span style={{ color: cpuColor }}>{c.cpu_percent.toFixed(2)}%</span>
                              </div>
                              <div className="h-1.5 bg-[#1E293B] rounded-full overflow-hidden">
                                <div
                                  className="h-full rounded-full"
                                  style={{ width: `${cpuPct}%`, backgroundColor: cpuColor, boxShadow: `0 0 8px ${cpuColor}` }}
                                />
                              </div>
                            </div>
                            <div>
                              <div className="flex justify-between mb-1">
                                <span className="text-[#94A3B8]">Memory</span>
                                <span className="text-[#A78BFA]">{formatBytes(c.memory_bytes)}</span>
                              </div>
                              <div className="h-1.5 bg-[#1E293B] rounded-full overflow-hidden">
                                <div
                                  className="h-full rounded-full bg-[#A78BFA]"
                                  style={{ width: `${memPct}%`, boxShadow: '0 0 8px #A78BFA' }}
                                />
                              </div>
                            </div>
                          </div>

                          <div className="pt-2 border-t border-[#1E293B] flex items-center justify-between text-[11px] font-mono tabular-nums text-[#94A3B8]">
                            <span>RX <strong className="text-[#22D3EE]">{formatBytes(c.rx_bytes)}</strong></span>
                            <span>TX <strong className="text-[#10B981]">{formatBytes(c.tx_bytes)}</strong></span>
                          </div>
                        </div>
                      )
                    })}
                  </div>
                ) : (
                  <div className="cockpit-card rounded-xl overflow-hidden">
                    <div className="overflow-x-auto">
                      <table className="w-full text-xs font-mono text-left">
                        <thead className="bg-[#090B10] text-[#94A3B8] uppercase tracking-wider">
                          <tr>
                            <th className="px-4 py-2.5">Name</th>
                            <th className="px-4 py-2.5">Image</th>
                            <th className="px-4 py-2.5">CPU %</th>
                            <th className="px-4 py-2.5">Memory</th>
                            <th className="px-4 py-2.5">RX</th>
                            <th className="px-4 py-2.5">TX</th>
                            <th className="px-4 py-2.5">Last Seen</th>
                          </tr>
                        </thead>
                        <tbody className="divide-y divide-[#1E293B]/60 tabular-nums">
                          {filteredContainers.map((c) => (
                            <tr key={c.name} className="hover:bg-[#1E293B]/30">
                              <td className="px-4 py-2.5 font-semibold text-[#F1F5F9]">{c.name}</td>
                              <td className="px-4 py-2.5 text-[#64748B]">{c.image || '—'}</td>
                              <td className="px-4 py-2.5 text-[#22D3EE]">{c.cpu_percent.toFixed(2)}%</td>
                              <td className="px-4 py-2.5 text-[#A78BFA]">{formatBytes(c.memory_bytes)}</td>
                              <td className="px-4 py-2.5 text-[#CBD5E1]">{formatBytes(c.rx_bytes)}</td>
                              <td className="px-4 py-2.5 text-[#CBD5E1]">{formatBytes(c.tx_bytes)}</td>
                              <td className="px-4 py-2.5 text-[#64748B]">
                                {c.last_seen > 0 ? new Date(c.last_seen * 1000).toLocaleTimeString([], { hour12: false }) : '—'}
                              </td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  </div>
                )}
              </>
            )}
          </section>
        )}

        {tab === 'files' && <FilesTab apiFetch={apiFetch} />}

        {tab === 'status' && (
          <section className="cockpit-card rounded-xl overflow-hidden">
            <div className="px-5 py-3.5 border-b border-[#1E293B]">
              <h2 className="text-sm font-mono uppercase tracking-[0.14em] text-[#F1F5F9]">
                Exporter Scrape Targets
              </h2>
            </div>
            <div className="overflow-x-auto">
              <table className="w-full text-xs font-mono text-left">
                <thead className="bg-[#090B10] text-[#94A3B8] uppercase tracking-wider">
                  <tr>
                    <th className="px-4 py-2.5">Job</th>
                    <th className="px-4 py-2.5">Endpoint</th>
                    <th className="px-4 py-2.5">Health</th>
                    <th className="px-4 py-2.5">Last Scrape</th>
                    <th className="px-4 py-2.5">Error</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#1E293B]/60 tabular-nums">
                  {targets.map((t) => (
                    <tr key={t.job} className="hover:bg-[#1E293B]/30">
                      <td className="px-4 py-2.5 font-semibold text-[#F1F5F9]">{t.job}</td>
                      <td className="px-4 py-2.5 text-[#22D3EE]">{t.endpoint}</td>
                      <td className="px-4 py-2.5">
                        <span
                          className={`text-[10px] uppercase px-2 py-0.5 rounded-full border ${
                            t.health === 'up'
                              ? 'bg-[#10B981]/10 text-[#10B981] border-[#10B981]/30 shadow-[0_0_8px_rgba(16,185,129,0.25)]'
                              : 'bg-[#F43F5E]/10 text-[#F43F5E] border-[#F43F5E]/30 shadow-[0_0_8px_rgba(244,63,94,0.25)]'
                          }`}
                        >
                          {t.health}
                        </span>
                      </td>
                      <td className="px-4 py-2.5 text-[#94A3B8]">{t.last_scrape || '—'}</td>
                      <td className="px-4 py-2.5 text-[#F43F5E]">{t.last_error || '—'}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </section>
        )}

        {tab === 'logs' && (
          <section className="cockpit-card rounded-xl overflow-hidden">
            <div className="px-5 py-3.5 border-b border-[#1E293B] flex flex-wrap items-center justify-between gap-3">
              <div className="flex items-center gap-3">
                <h2 className="text-sm font-mono uppercase tracking-[0.14em] text-[#F1F5F9]">
                  Live Terminal Logs
                </h2>
                <select
                  value={logComponent}
                  onChange={(e) => {
                    setLogLines([])
                    setLogComponent(e.target.value)
                  }}
                  className="rounded-md bg-[#090B10] border border-[#1E293B] px-2.5 py-1 text-xs font-mono text-[#F1F5F9]"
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
                  className="rounded-md bg-[#090B10] border border-[#1E293B] hover:border-[#334155] px-3 py-1 text-xs font-mono text-[#22D3EE]"
                >
                  {logsPaused ? 'Resume' : 'Pause'}
                </button>
                <button
                  onClick={() => setLogLines([])}
                  className="rounded-md bg-[#090B10] border border-[#1E293B] hover:border-[#334155] px-3 py-1 text-xs font-mono text-[#94A3B8]"
                >
                  Clear
                </button>
              </div>
            </div>
            <div className="bg-[#05070B] text-[#E2E8F0] font-mono text-xs p-4 h-[28rem] overflow-y-auto space-y-1 leading-relaxed">
              {logLines.length === 0 ? (
                <p className="text-[#64748B]">Waiting for journald stream…</p>
              ) : (
                logLines.map((line, i) => (
                  <div key={i} className="hover:bg-[#111621] px-1 rounded">
                    {line}
                  </div>
                ))
              )}
              <div ref={logEndRef} />
            </div>
          </section>
        )}
      </main>
    </div>
  )
}
