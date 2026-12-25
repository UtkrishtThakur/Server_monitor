import { useEffect, useRef } from 'react'
import * as echarts from 'echarts'

export interface RangeSeries {
  label: string
  points: [number, number][]
}

export type ChartUnit = 'percent' | 'bytes_per_sec' | 'count'

interface LiveChartProps {
  series: RangeSeries[]
  unit: ChartUnit
  accent?: string
  height?: number
}

function hexToRgba(hex: string, alpha: number): string {
  const clean = hex.replace('#', '')
  if (clean.length !== 6) return `rgba(34, 211, 238, ${alpha})`
  const r = parseInt(clean.slice(0, 2), 16)
  const g = parseInt(clean.slice(2, 4), 16)
  const b = parseInt(clean.slice(4, 6), 16)
  return `rgba(${r}, ${g}, ${b}, ${alpha})`
}

function formatValue(val: number, unit: ChartUnit): string {
  if (!Number.isFinite(val)) return '—'
  if (unit === 'percent') return `${val.toFixed(1)}%`
  if (unit === 'bytes_per_sec') {
    if (val >= 1024 * 1024) return `${(val / (1024 * 1024)).toFixed(2)} MB/s`
    if (val >= 1024) return `${(val / 1024).toFixed(1)} KB/s`
    return `${val.toFixed(0)} B/s`
  }
  return val.toFixed(0)
}

function formatAxisTime(tsMs: number): string {
  const d = new Date(tsMs)
  return d.toLocaleTimeString([], { hour12: false, hour: '2-digit', minute: '2-digit', second: '2-digit' })
}

export default function LiveChart({ series, unit, accent = '#22D3EE', height = 160 }: LiveChartProps) {
  const containerRef = useRef<HTMLDivElement | null>(null)
  const chartRef = useRef<echarts.ECharts | null>(null)

  useEffect(() => {
    const el = containerRef.current
    if (!el) return
    const chart = echarts.init(el)
    chartRef.current = chart

    const ro = new ResizeObserver(() => {
      chart.resize()
    })
    ro.observe(el)

    return () => {
      ro.disconnect()
      chart.dispose()
      chartRef.current = null
    }
  }, [])

  useEffect(() => {
    const chart = chartRef.current
    if (!chart) return

    const secondaryPalette = [accent, '#10B981', '#A78BFA', '#F59E0B', '#F43F5E']
    const visibleSeries = series.slice(0, 5)
    const option: echarts.EChartsOption = {
      animation: false,
      grid: { top: 14, right: 14, bottom: 24, left: 52 },
      tooltip: {
        trigger: 'axis',
        backgroundColor: '#0F172A',
        borderColor: '#334155',
        borderWidth: 1,
        textStyle: { color: '#F1F5F9', fontSize: 12, fontFamily: 'JetBrains Mono, monospace' },
        axisPointer: {
          type: 'cross',
          lineStyle: { color: 'rgba(148, 163, 184, 0.35)', type: 'dashed' },
          crossStyle: { color: 'rgba(148, 163, 184, 0.25)' },
          label: { backgroundColor: '#1E293B', color: '#F1F5F9' },
        },
        formatter: (params: unknown) => {
          const items = Array.isArray(params) ? params : []
          if (items.length === 0) return ''
          const first = items[0] as { axisValue: number }
          const lines = [
            `<div style="font-weight:600;color:#94A3B8;margin-bottom:4px;">${formatAxisTime(first.axisValue)}</div>`,
          ]
          for (const item of items as { seriesName: string; color: string; data: [number, number] }[]) {
            lines.push(
              `<div style="display:flex;justify-content:space-between;gap:14px;">` +
                `<span><span style="display:inline-block;width:7px;height:7px;border-radius:50%;background:${item.color};margin-right:6px;box-shadow:0 0 6px ${item.color};"></span>${item.seriesName}</span>` +
                `<strong style="font-variant-numeric:tabular-nums;">${formatValue(item.data[1], unit)}</strong>` +
                `</div>`,
            )
          }
          return lines.join('')
        },
      },
      xAxis: {
        type: 'time',
        axisLine: { lineStyle: { color: '#1E293B' } },
        axisTick: { show: false },
        axisLabel: {
          color: '#64748B',
          fontSize: 10,
          fontFamily: 'JetBrains Mono, monospace',
          formatter: (val: number) => {
            const d = new Date(val)
            return d.toLocaleTimeString([], { hour12: false, hour: '2-digit', minute: '2-digit' })
          },
        },
      },
      yAxis: {
        type: 'value',
        min: unit === 'percent' ? 0 : undefined,
        max: unit === 'percent' ? 100 : undefined,
        splitNumber: 3,
        splitLine: { lineStyle: { color: 'rgba(148, 163, 184, 0.12)', type: 'dashed', width: 1 } },
        axisLabel: {
          color: '#64748B',
          fontSize: 10,
          fontFamily: 'JetBrains Mono, monospace',
          formatter: (val: number) => formatValue(val, unit),
        },
      },
      series: visibleSeries.map((s, idx) => {
        const color = secondaryPalette[idx % secondaryPalette.length]
        const data = s.points.map(([ts, v]) => [ts * 1000, v] as [number, number])
        const lastPt = data.length > 0 ? data[data.length - 1] : null
        return {
          name: s.label || 'total',
          type: 'line',
          showSymbol: false,
          smooth: 0.25,
          lineStyle: {
            color,
            width: idx === 0 ? 2 : 1.4,
            shadowColor: idx === 0 ? hexToRgba(color, 0.55) : undefined,
            shadowBlur: idx === 0 ? 8 : 0,
          },
          itemStyle: { color },
          areaStyle:
            idx === 0
              ? {
                  color: new echarts.graphic.LinearGradient(0, 0, 0, 1, [
                    { offset: 0, color: hexToRgba(color, 0.30) },
                    { offset: 1, color: hexToRgba(color, 0.01) },
                  ]),
                }
              : undefined,
          markPoint:
            idx === 0 && lastPt
              ? {
                  symbol: 'circle',
                  symbolSize: 8,
                  silent: true,
                  itemStyle: {
                    color,
                    borderColor: '#090B10',
                    borderWidth: 2,
                    shadowColor: color,
                    shadowBlur: 12,
                  },
                  label: { show: false },
                  data: [{ name: 'Latest', coord: lastPt }],
                }
              : undefined,
          data,
        }
      }),
    }

    chart.setOption(option, true)
  }, [series, unit, accent])

  return <div ref={containerRef} style={{ width: '100%', height: `${height}px` }} />
}
