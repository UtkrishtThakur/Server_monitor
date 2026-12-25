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
  const [sortBy, setSortBy] = useState<'name' | 'size'>('name')
  const [filter, setFilter] = useState('')
  const [statusMsg, setStatusMsg] = useState('')
  const [rescanning, setRescanning] = useState(false)

  const loadSummaryAndTree = useCallback(
    async (targetPath: string) => {
      setStatusMsg('')
      try {
        const [sumRes, treeRes] = await Promise.all([
          apiFetch('/api/v1/fs/summary'),
          apiFetch(`/api/v1/fs/tree?path=${encodeURIComponent(targetPath)}&depth=3`),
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
          setExpanded({ [data.path]: true })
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
    if (node.path === targetPath) {
      return { ...node, children }
    }
    if (!node.children) return node
    return {
      ...node,
      children: node.children.map((c) => attachChildren(c, targetPath, children)),
    }
  }

  const toggleNode = async (node: FSNode) => {
    if (node.type !== 'dir') return
    const nextOpen = !expanded[node.path]
    setExpanded((prev) => ({ ...prev, [node.path]: nextOpen }))
    if (nextOpen && node.hasChildren && (!node.children || node.children.length === 0)) {
      setLoadingPaths((prev) => ({ ...prev, [node.path]: true }))
      try {
        const r = await apiFetch(`/api/v1/fs/children?path=${encodeURIComponent(node.path)}`)
        if (r.ok) {
          const payload = (await r.json()) as { children?: FSNode[] }
          setTree((prev) => (prev ? attachChildren(prev, node.path, payload.children ?? []) : prev))
        }
      } finally {
        setLoadingPaths((prev) => ({ ...prev, [node.path]: false }))
      }
    }
  }

  const handleRescan = async () => {
    setRescanning(true)
    setStatusMsg('')
    try {
      const r = await apiFetch('/api/v1/fs/rescan', { method: 'POST' })
      if (r.status === 202) {
        setStatusMsg('Background rescan started. Refreshing summary shortly…')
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
    if (rootPath === '/') return ['/']
    const segs = rootPath.split('/').filter(Boolean)
    return ['/', ...segs.map((_, i) => '/' + segs.slice(0, i + 1).join('/'))]
  }, [rootPath])

  const sortNodes = (nodes: FSNode[]) => {
    const q = filter.trim().toLowerCase()
    const filtered = q ? nodes.filter((n) => n.name.toLowerCase().includes(q) || n.path.toLowerCase().includes(q)) : nodes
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
    const isDir = node.type === 'dir'
    const isOpen = Boolean(expanded[node.path])
    const isLoading = Boolean(loadingPaths[node.path])
    const icon = isDir ? (isOpen ? '▾' : '▸') : node.type === 'symlink' ? '↗' : '·'
    return (
      <div key={node.path}>
        <div
          onClick={() => isDir && void toggleNode(node)}
          className={`flex items-center justify-between gap-4 px-4 py-1.5 text-sm border-b border-[#EFECE6] ${
            isDir ? 'cursor-pointer hover:bg-[#F8F7F4]' : ''
          }`}
          style={{ paddingLeft: `${16 + depth * 18}px` }}
        >
          <div className="flex items-center gap-2 min-w-0">
            <span className="w-3 text-[#243B53] font-mono text-xs">{icon}</span>
            <span className={`truncate ${isDir ? 'font-medium text-[#161616]' : 'text-[#374151]'}`}>
              {node.name}
            </span>
            {isLoading && <span className="text-xs text-[#6B7280]">loading…</span>}
          </div>
          <div className="flex items-center gap-6 shrink-0 text-xs text-[#4B5563] tabular-nums">
            <span className="hidden sm:inline font-mono">{node.mode}</span>
            <span className="w-20 text-right">{formatBytes(node.size)}</span>
            <span className="hidden md:inline w-36 text-right">{formatTime(node.mtime)}</span>
          </div>
        </div>
        {isDir && isOpen && node.children && node.children.length > 0 && (
          <div>{sortNodes(node.children).map((c) => renderNode(c, depth + 1))}</div>
        )}
      </div>
    )
  }

  return (
    <section className="space-y-4">
      <div className="bg-[#FFFFFF] border border-[#E5E3DC] rounded-lg px-5 py-4 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex flex-wrap items-center gap-4 text-xs text-[#243B53] tabular-nums">
            <span className="uppercase tracking-wider font-semibold">Filesystem Map</span>
            {summary && (
              <>
                <span>{summary.totalDirs.toLocaleString()} dirs</span>
                <span>{summary.totalFiles.toLocaleString()} files</span>
                <span>{formatBytes(summary.totalBytes)}</span>
                <span className="text-[#6B7280]">Last scan: {formatTime(summary.generatedAt)}</span>
              </>
            )}
          </div>
          <button
            onClick={() => void handleRescan()}
            disabled={rescanning}
            className="rounded-md bg-[#1E3A5F] hover:bg-[#243B53] disabled:opacity-50 text-white text-xs font-medium px-3 py-1.5"
          >
            {rescanning ? 'Starting…' : 'Rescan'}
          </button>
        </div>

        {summary?.partitions && summary.partitions.length > 0 && (
          <div className="flex flex-wrap gap-2">
            {summary.partitions.map((p) => {
              const pct = p.total > 0 ? Math.min(100, (p.used / p.total) * 100) : 0
              return (
                <button
                  key={p.mountpoint}
                  onClick={() => setRootPath(p.mountpoint)}
                  className={`text-left border rounded-md px-3 py-1.5 text-xs transition-colors ${
                    rootPath === p.mountpoint
                      ? 'border-[#1E3A5F] bg-[#F8F7F4]'
                      : 'border-[#E5E3DC] hover:bg-[#F8F7F4]'
                  }`}
                >
                  <div className="flex items-center gap-2">
                    <span className="font-mono font-medium text-[#161616]">{p.mountpoint}</span>
                    <span className="text-[#6B7280]">{p.fstype}</span>
                  </div>
                  <div className="mt-1 h-1.5 w-32 bg-[#EFECE6] rounded-full overflow-hidden">
                    <div className="h-full bg-[#1E3A5F]" style={{ width: `${pct}%` }} />
                  </div>
                  <div className="mt-0.5 text-[10px] text-[#6B7280] tabular-nums">
                    {formatBytes(p.used)} / {formatBytes(p.total)}
                  </div>
                </button>
              )
            })}
          </div>
        )}

        {statusMsg && <p className="text-xs text-[#243B53]">{statusMsg}</p>}
      </div>

      <div className="bg-[#FFFFFF] border border-[#E5E3DC] rounded-lg overflow-hidden">
        <div className="px-5 py-3 border-b border-[#E5E3DC] flex flex-wrap items-center justify-between gap-3">
          <div className="flex flex-wrap items-center gap-1 text-xs font-mono">
            {breadcrumbs.map((bc, idx) => (
              <span key={bc} className="flex items-center gap-1">
                {idx > 0 && <span className="text-[#9CA3AF]">/</span>}
                <button
                  onClick={() => setRootPath(bc)}
                  className="text-[#1E3A5F] hover:underline"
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
              className="w-48 rounded-md border border-[#D4D1C7] px-2.5 py-1 text-xs focus:outline-none focus:ring-2 focus:ring-[#1E3A5F]"
            />
            <button
              onClick={() => setSortBy((s) => (s === 'name' ? 'size' : 'name'))}
              className="rounded-md border border-[#D4D1C7] px-2.5 py-1 text-xs text-[#243B53]"
            >
              Sort: {sortBy === 'name' ? 'Name' : 'Size'}
            </button>
          </div>
        </div>
        <div>
          {tree ? (
            renderNode(tree, 0)
          ) : (
            <p className="px-5 py-6 text-sm text-[#6B7280]">No filesystem snapshot loaded yet.</p>
          )}
        </div>
      </div>
    </section>
  )
}
