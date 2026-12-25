import { useCallback, useEffect, useMemo, useState } from 'react'

export interface FSNode {
  name: string
  path: string
  type: 'dir' | 'file' | 'symlink'
  size: number
  mode: string
  mtime: number
  hasChildren: boolean
  children?: FSNode[]
  loaded?: boolean
}

export interface FSPartition {
  mountpoint: string
  fstype: string
  total: number
  used: number
  avail: number
}

export interface FSSummary {
  generatedAt: number
  durationMs: number
  totalDirs: number
  totalFiles: number
  totalBytes: number
  skippedPaths: number
  partitions: FSPartition[]
  lastDiff?: { addedCount: number; removedCount: number }
}

interface FilesTabProps {
  apiFetch: (url: string, init?: RequestInit) => Promise<Response>
}

function normalizePath(p: string): string {
  if (!p || p === '/') return '/'
  const cleaned = p.replace(/\/+$/, '')
  return cleaned === '' ? '/' : cleaned
}

function formatBytes(b: number): string {
  if (!Number.isFinite(b) || b <= 0) return '0 B'
  if (b >= 1024 ** 4) return `${(b / 1024 ** 4).toFixed(2)} TiB`
  if (b >= 1024 ** 3) return `${(b / 1024 ** 3).toFixed(2)} GiB`
  if (b >= 1024 ** 2) return `${(b / 1024 ** 2).toFixed(1)} MiB`
  if (b >= 1024) return `${(b / 1024).toFixed(1)} KiB`
  return `${b.toFixed(0)} B`
}

function formatTime(unixSec: number): string {
  if (!unixSec) return '—'
  return new Date(unixSec * 1000).toLocaleString([], { hour12: false })
}

export default function FilesTab({ apiFetch }: FilesTabProps) {
  const [summary, setSummary] = useState<FSSummary | null>(null)
  const [rootPath, setRootPath] = useState('/')
  const [tree, setTree] = useState<FSNode | null>(null)
  const [expanded, setExpanded] = useState<Record<string, boolean>>({ '/': true })
  const [loadingPaths, setLoadingPaths] = useState<Record<string, boolean>>({})
  const [nodeErrors, setNodeErrors] = useState<Record<string, string>>({})
  const [sortBy, setSortBy] = useState<'name' | 'size'>('name')
  const [filter, setFilter] = useState('')
  const [statusMsg, setStatusMsg] = useState('')
  const [rescanning, setRescanning] = useState(false)

  const loadSummaryAndTree = useCallback(
    async (targetPath: string) => {
      const norm = normalizePath(targetPath)
      setStatusMsg('')
      setNodeErrors({})
      try {
        const [sumRes, treeRes] = await Promise.all([
          apiFetch('/api/v1/fs/summary'),
          apiFetch(`/api/v1/fs/tree?path=${encodeURIComponent(norm)}&depth=3`),
        ])
        if (sumRes.ok) {
          setSummary((await sumRes.json()) as FSSummary)
        } else if (sumRes.status === 503) {
          setStatusMsg('Initial filesystem scan is in progress…')
        } else {
          setStatusMsg('fs-mapper is unavailable.')
        }
        if (treeRes.ok) {
          const data = (await treeRes.json()) as FSNode
          setTree(data)
          setExpanded({ [normalizePath(data.path)]: true })
        }
      } catch {
        setStatusMsg('Unable to reach filesystem mapper API.')
      }
    },
    [apiFetch],
  )

  useEffect(() => {
    void loadSummaryAndTree(rootPath)
  }, [loadSummaryAndTree, rootPath])

  const attachChildren = (node: FSNode, targetPath: string, children: FSNode[]): FSNode => {
    if (normalizePath(node.path) === targetPath) {
      return { ...node, children, loaded: true, hasChildren: children.length > 0 }
    }
    if (!node.children || node.children.length === 0) return node
    return {
      ...node,
      children: node.children.map((c) => attachChildren(c, targetPath, children)),
    }
  }

  const toggleNode = async (node: FSNode) => {
    if (node.type !== 'dir') return
    const key = normalizePath(node.path)
    if (loadingPaths[key]) return

    const nextOpen = !expanded[key]
    setExpanded((prev) => ({ ...prev, [key]: nextOpen }))

    const needsFetch =
      nextOpen && node.hasChildren && !node.loaded && (!node.children || node.children.length === 0)

    if (!needsFetch) return

    setLoadingPaths((prev) => ({ ...prev, [key]: true }))
    setNodeErrors((prev) => {
      const next = { ...prev }
      delete next[key]
      return next
    })

    try {
      const r = await apiFetch(`/api/v1/fs/children?path=${encodeURIComponent(key)}`)
      if (!r.ok) {
        setNodeErrors((prev) => ({ ...prev, [key]: `HTTP ${r.status}` }))
        return
      }
      const payload = (await r.json()) as { children?: FSNode[] }
      const children = Array.isArray(payload.children) ? payload.children : []
      setTree((prev) => (prev ? attachChildren(prev, key, children) : prev))
    } catch {
      setNodeErrors((prev) => ({ ...prev, [key]: 'Failed to load children' }))
    } finally {
      setLoadingPaths((prev) => {
        const next = { ...prev }
        delete next[key]
        return next
      })
    }
  }

  const handleRescan = async () => {
    setRescanning(true)
    setStatusMsg('')
    try {
      const r = await apiFetch('/api/v1/fs/rescan', { method: 'POST' })
      if (r.status === 202) {
        setStatusMsg('Background rescan started. Click a partition or refresh shortly.')
      } else if (r.status === 409) {
        setStatusMsg('A filesystem scan is already running.')
      } else {
        setStatusMsg('Could not start rescan.')
      }
    } finally {
      setRescanning(false)
    }
  }

  const breadcrumbs = useMemo(() => {
    const norm = normalizePath(rootPath)
    if (norm === '/') return ['/']
    const segs = norm.split('/').filter(Boolean)
    return ['/', ...segs.map((_, i) => '/' + segs.slice(0, i + 1).join('/'))]
  }, [rootPath])

  const sortNodes = (nodes: FSNode[]) => {
    const q = filter.trim().toLowerCase()
    const filtered = q
      ? nodes.filter((n) => n.name.toLowerCase().includes(q) || n.path.toLowerCase().includes(q))
      : nodes
    return [...filtered].sort((a, b) => {
      if (a.type !== b.type) {
        if (a.type === 'dir') return -1
        if (b.type === 'dir') return 1
      }
      if (sortBy === 'size') return b.size - a.size
      return a.name.localeCompare(b.name)
    })
  }

  const renderNode = (node: FSNode, depth: number) => {
    const key = normalizePath(node.path)
    const isDir = node.type === 'dir'
    const isOpen = Boolean(expanded[key])
    const isLoading = Boolean(loadingPaths[key])
    const errMsg = nodeErrors[key]
    const hasKids = Boolean(node.children && node.children.length > 0)

    const typeColor =
      node.type === 'dir'
        ? 'text-[#F59E0B]'
        : node.type === 'symlink'
          ? 'text-[#A78BFA]'
          : 'text-[#64748B]'

    return (
      <div key={key} className="tree-reveal">
        <div
          onClick={() => isDir && void toggleNode(node)}
          className={`relative flex items-center justify-between gap-4 px-4 py-1.5 text-sm border-b border-[#1E293B]/60 transition-colors ${
            isDir ? 'cursor-pointer hover:bg-[#1E293B]/45' : 'hover:bg-[#1E293B]/25'
          }`}
          style={{ paddingLeft: `${16 + depth * 20}px` }}
        >
          {depth > 0 && (
            <>
              <span
                className="pointer-events-none absolute top-0 bottom-0 border-l border-[#1E293B]"
                style={{ left: `${8 + (depth - 1) * 20 + 6}px` }}
              />
              <span
                className="pointer-events-none absolute top-1/2 border-t border-[#1E293B]"
                style={{ left: `${8 + (depth - 1) * 20 + 6}px`, width: '10px' }}
              />
            </>
          )}
          <div className="flex items-center gap-2 min-w-0">
            {isDir ? (
              <span
                className={`inline-block w-3 text-[#22D3EE] text-[10px] transition-transform duration-150 ${
                  isOpen ? 'rotate-90' : ''
                }`}
              >
                ▶
              </span>
            ) : (
              <span className={`inline-block w-3 text-center font-mono text-xs ${typeColor}`}>
                {node.type === 'symlink' ? '↗' : '•'}
              </span>
            )}
            <span
              className={`truncate font-mono text-xs sm:text-sm ${
                isDir ? 'font-medium text-[#F1F5F9]' : node.type === 'symlink' ? 'text-[#C4B5FD]' : 'text-[#CBD5E1]'
              }`}
            >
              {node.name}
            </span>
            {isLoading && (
              <span className="inline-flex items-center gap-1 text-[11px] font-mono text-[#22D3EE]">
                <span className="inline-block w-2.5 h-2.5 rounded-full border-2 border-[#22D3EE]/30 border-t-[#22D3EE] animate-spin" />
                loading
              </span>
            )}
            {errMsg && (
              <span className="text-[11px] font-mono text-[#F43F5E]">({errMsg})</span>
            )}
            {isDir && node.loaded && !hasKids && !isLoading && (
              <span className="text-[11px] font-mono text-[#64748B]">(empty)</span>
            )}
          </div>
          <div className="flex items-center gap-6 shrink-0 text-xs font-mono text-[#94A3B8] tabular-nums">
            <span className="hidden sm:inline text-[#64748B]">{node.mode}</span>
            <span className={`w-20 text-right ${isDir ? 'text-[#F59E0B]' : 'text-[#CBD5E1]'}`}>
              {formatBytes(node.size)}
            </span>
            <span className="hidden md:inline w-40 text-right text-[#64748B]">
              {formatTime(node.mtime)}
            </span>
          </div>
        </div>
        {isDir && (
          <div className="tree-collapse" data-open={isOpen && hasKids ? 'true' : 'false'}>
            <div className="tree-collapse-inner">
              {hasKids && sortNodes(node.children!).map((c) => renderNode(c, depth + 1))}
            </div>
          </div>
        )}
      </div>
    )
  }

  return (
    <section className="space-y-4">
      <div className="cockpit-card rounded-xl px-5 py-4 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex flex-wrap items-center gap-4 text-xs font-mono tabular-nums">
            <span className="uppercase tracking-[0.16em] text-[#22D3EE] font-semibold">
              NVMe / Filesystem Map
            </span>
            {summary && (
              <>
                <span className="text-[#F1F5F9]">{summary.totalDirs.toLocaleString()} dirs</span>
                <span className="text-[#F1F5F9]">{summary.totalFiles.toLocaleString()} files</span>
                <span className="text-[#A78BFA]">{formatBytes(summary.totalBytes)}</span>
                <span className="text-[#64748B]">Last scan: {formatTime(summary.generatedAt)}</span>
              </>
            )}
          </div>
          <button
            onClick={() => void handleRescan()}
            disabled={rescanning}
            className="rounded-md bg-[#22D3EE]/15 hover:bg-[#22D3EE]/25 border border-[#22D3EE]/40 disabled:opacity-50 text-[#22D3EE] text-xs font-mono font-medium px-3 py-1.5 transition-colors"
          >
            {rescanning ? 'Starting…' : 'Rescan'}
          </button>
        </div>

        {summary?.partitions && summary.partitions.length > 0 && (
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-3">
            {summary.partitions.map((p) => {
              const pct = p.total > 0 ? Math.min(100, (p.used / p.total) * 100) : 0
              const barColor =
                pct >= 90 ? '#F43F5E' : pct >= 75 ? '#F59E0B' : '#22D3EE'
              const isSelected = normalizePath(rootPath) === normalizePath(p.mountpoint)
              return (
                <button
                  key={p.mountpoint}
                  onClick={() => setRootPath(p.mountpoint)}
                  className={`text-left rounded-lg border px-4 py-3 transition-all ${
                    isSelected
                      ? 'border-[#22D3EE]/60 bg-[#22D3EE]/10 shadow-[0_0_20px_-10px_rgba(34,211,238,0.5)]'
                      : 'border-[#1E293B] bg-[#090B10]/70 hover:border-[#334155]'
                  }`}
                >
                  <div className="flex items-center justify-between gap-2 font-mono text-xs">
                    <span className="font-semibold text-[#F1F5F9] truncate">{p.mountpoint}</span>
                    <span className="text-[10px] uppercase px-1.5 py-0.5 rounded bg-[#1E293B] text-[#94A3B8]">
                      {p.fstype}
                    </span>
                  </div>
                  <div className="mt-2.5 h-1.5 w-full bg-[#1E293B] rounded-full overflow-hidden">
                    <div
                      className="h-full rounded-full transition-all duration-300"
                      style={{
                        width: `${pct}%`,
                        backgroundColor: barColor,
                        boxShadow: `0 0 8px ${barColor}`,
                      }}
                    />
                  </div>
                  <div className="mt-1.5 flex items-center justify-between text-[11px] font-mono tabular-nums text-[#94A3B8]">
                    <span>{formatBytes(p.used)} used</span>
                    <span style={{ color: barColor }}>{pct.toFixed(1)}%</span>
                    <span>{formatBytes(p.total)}</span>
                  </div>
                </button>
              )
            })}
          </div>
        )}

        {statusMsg && <p className="text-xs font-mono text-[#22D3EE]">{statusMsg}</p>}
      </div>

      <div className="cockpit-card rounded-xl overflow-hidden">
        <div className="px-5 py-3 border-b border-[#1E293B] flex flex-wrap items-center justify-between gap-3 bg-[#0D111A]/60">
          <div className="flex flex-wrap items-center gap-1 text-xs font-mono">
            {breadcrumbs.map((bc, idx) => (
              <span key={bc} className="flex items-center gap-1">
                {idx > 0 && <span className="text-[#475569]">/</span>}
                <button
                  onClick={() => setRootPath(bc)}
                  className="text-[#22D3EE] hover:text-white transition-colors"
                >
                  {bc === '/' ? '/' : bc.split('/').pop()}
                </button>
              </span>
            ))}
          </div>
          <div className="flex items-center gap-2">
            <input
              type="search"
              placeholder="Filter loaded entries…"
              value={filter}
              onChange={(e) => setFilter(e.target.value)}
              className="w-48 rounded-md bg-[#090B10] border border-[#1E293B] px-2.5 py-1 text-xs font-mono text-[#F1F5F9] placeholder-[#64748B] focus:outline-none focus:border-[#22D3EE]"
            />
            <button
              onClick={() => setSortBy((s) => (s === 'name' ? 'size' : 'name'))}
              className="rounded-md bg-[#090B10] border border-[#1E293B] hover:border-[#334155] px-2.5 py-1 text-xs font-mono text-[#94A3B8]"
            >
              Sort: {sortBy === 'name' ? 'Name' : 'Size'}
            </button>
          </div>
        </div>
        <div>
          {tree ? (
            renderNode(tree, 0)
          ) : (
            <p className="px-5 py-6 text-sm font-mono text-[#64748B]">
              No filesystem snapshot loaded yet.
            </p>
          )}
        </div>
      </div>
    </section>
  )
}
