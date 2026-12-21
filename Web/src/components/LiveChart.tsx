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
  height?: number
}

const PALETTE = ['#1E3A5F', '#4A6FA5', '#6B8EAD', '#8DA9C4', '#243B53']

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

export default function LiveChart({ series, unit, height = 160 }: LiveChartProps) {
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

    const visibleSeries = series.slice(0, 5)
    const option: echarts.EChartsOption = {
      animation: false,
      grid: { top: 10, right: 12, bottom: 24, left: 52 },
      tooltip: {
        trigger: 'axis',
        backgroundColor: '#FFFFFF',
        borderColor: '#E5E3DC',
        borderWidth: 1,
        textStyle: { color: '#161616', fontSize: 12 },
        formatter: (params: unknown) => {
          const items = Array.isArray(params) ? params : []
          if (items.length === 0) return ''
          const first = items[0] as { axisValue: number }
          const lines = [`<div style="font-weight:600;margin-bottom:4px;">${formatAxisTime(first.axisValue)}</div>`]
          for (const item of items as { seriesName: string; color: string; data: [number, number] }[]) {
            lines.push(
              `<div style="display:flex;justify-content:space-between;gap:12px;">` +
                `<span><span style="display:inline-block;width:7px;height:7px;border-radius:50%;background:${item.color};margin-right:6px;"></span>${item.seriesName}</span>` +
                `<strong style="font-variant-numeric:tabular-nums;">${formatValue(item.data[1], unit)}</strong>` +
                `</div>`,
            )
          }
          return lines.join('')
        },
      },
      xAxis: {
        type: 'time',
        axisLine: { lineStyle: { color: '#E5E3DC' } },
        axisTick: { show: false },
        axisLabel: {
          color: '#6B7280',
          fontSize: 10,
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
        splitLine: { lineStyle: { color: '#ECEAE4', width: 1 } },
        axisLabel: {
          color: '#6B7280',
          fontSize: 10,
          formatter: (val: number) => formatValue(val, unit),
        },
      },
      series: visibleSeries.map((s, idx) => {
        const color = PALETTE[idx % PALETTE.length]
        return {
          name: s.label || 'total',
          type: 'line',
          showSymbol: false,
          smooth: 0.2,
          lineStyle: { color, width: 1.75 },
          itemStyle: { color },
          areaStyle:
            idx === 0
              ? {
                  color: new echarts.graphic.LinearGradient(0, 0, 0, 1, [
                    { offset: 0, color: 'rgba(30, 58, 95, 0.22)' },
                    { offset: 1, color: 'rgba(30, 58, 95, 0.01)' },
                  ]),
                }
              : undefined,
          data: s.points.map(([ts, v]) => [ts * 1000, v]),
        }
      }),
    }

    chart.setOption(option, true)
  }, [series, unit])

  return <div ref={containerRef} style={{ width: '100%', height: `${height}px` }} />
}
