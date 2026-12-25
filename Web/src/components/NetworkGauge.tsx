import { useEffect, useRef } from 'react'
import * as echarts from 'echarts'
import { RangeSeries } from './LiveChart'

interface NetworkGaugeProps {
  series: RangeSeries[]
}

function formatRate(bytesPerSec: number): string {
  if (!Number.isFinite(bytesPerSec) || bytesPerSec <= 0) return '0 B/s'
  if (bytesPerSec >= 1024 * 1024) return `${(bytesPerSec / (1024 * 1024)).toFixed(2)} MB/s`
  if (bytesPerSec >= 1024) return `${(bytesPerSec / 1024).toFixed(1)} KB/s`
  return `${bytesPerSec.toFixed(0)} B/s`
}

export default function NetworkGauge({ series }: NetworkGaugeProps) {
  const gaugeRef = useRef<HTMLDivElement | null>(null)
  const sparkRef = useRef<HTMLDivElement | null>(null)
  const gaugeChartRef = useRef<echarts.ECharts | null>(null)
  const sparkChartRef = useRef<echarts.ECharts | null>(null)

  // Compute live total throughput and peak for dynamic gauge scaling
  const latestPoints: [number, number][] = []
  let peakRate = 0
  let totalNow = 0
  let rxEstimate = 0
  let txEstimate = 0

  if (series.length > 0) {
    const primary = series[0]
    const pointMap = new Map<number, number>()
    for (const s of series) {
      if (s.points.length > 0) {
        const last = s.points[s.points.length - 1][1]
        totalNow += last
        const l = s.label.toLowerCase()
        if (l.includes('tx') || l.includes('transmit')) txEstimate += last
        else rxEstimate += last
      }
      for (const [ts, v] of s.points) {
        pointMap.set(ts, (pointMap.get(ts) ?? 0) + v)
      }
    }
    const sorted = Array.from(pointMap.entries()).sort((a, b) => a[0] - b[0])
    for (const [ts, v] of sorted) {
      latestPoints.push([ts * 1000, v])
      if (v > peakRate) peakRate = v
    }
    if (latestPoints.length === 0 && primary.points.length > 0) {
      for (const [ts, v] of primary.points) latestPoints.push([ts * 1000, v])
    }
  }

  // Dynamic nice max in bytes/s (minimum 100 KB/s)
  const rawMax = Math.max(peakRate * 1.35, totalNow * 1.35, 100 * 1024)
  const maxRate = rawMax >= 1024 * 1024
    ? Math.ceil(rawMax / (1024 * 1024)) * 1024 * 1024
    : Math.ceil(rawMax / (10 * 1024)) * 10 * 1024

  useEffect(() => {
    if (!gaugeRef.current || !sparkRef.current) return
    const g = echarts.init(gaugeRef.current)
    const s = echarts.init(sparkRef.current)
    gaugeChartRef.current = g
    sparkChartRef.current = s

    const ro = new ResizeObserver(() => {
      g.resize()
      s.resize()
    })
    ro.observe(gaugeRef.current)
    ro.observe(sparkRef.current)

    return () => {
      ro.disconnect()
      g.dispose()
      s.dispose()
      gaugeChartRef.current = null
      sparkChartRef.current = null
    }
  }, [])

  useEffect(() => {
    const g = gaugeChartRef.current
    if (g) {
      g.setOption({
        animation: false,
        series: [
          {
            type: 'gauge',
            startAngle: 210,
            endAngle: -30,
            min: 0,
            max: maxRate,
            radius: '96%',
            center: ['50%', '60%'],
            progress: {
              show: true,
              width: 10,
              roundCap: true,
              itemStyle: {
                color: new echarts.graphic.LinearGradient(0, 0, 1, 0, [
                  { offset: 0, color: '#22D3EE' },
                  { offset: 0.45, color: '#10B981' },
                  { offset: 0.78, color: '#F59E0B' },
                  { offset: 1, color: '#F43F5E' },
                ]),
                shadowColor: 'rgba(34, 211, 238, 0.45)',
                shadowBlur: 10,
              },
            },
            axisLine: {
              roundCap: true,
              lineStyle: { width: 10, color: [[1, '#1E293B']] },
            },
            pointer: {
              show: true,
              length: '52%',
              width: 3,
              itemStyle: { color: '#F1F5F9', shadowColor: '#22D3EE', shadowBlur: 6 },
            },
            anchor: {
              show: true,
              size: 8,
              itemStyle: { color: '#090B10', borderColor: '#22D3EE', borderWidth: 2 },
            },
            axisTick: { show: false },
            splitLine: { length: 6, distance: 4, lineStyle: { color: '#334155', width: 1 } },
            axisLabel: { show: false },
            title: { show: false },
            detail: {
              valueAnimation: false,
              offsetCenter: [0, '38%'],
              fontSize: 18,
              fontWeight: 700,
              fontFamily: 'JetBrains Mono, monospace',
              color: '#F1F5F9',
              formatter: (v: number) => formatRate(v),
            },
            data: [{ value: totalNow }],
          },
        ],
      })
    }

    const s = sparkChartRef.current
    if (s) {
      s.setOption({
        animation: false,
        grid: { top: 4, right: 4, bottom: 4, left: 4 },
        xAxis: { type: 'time', show: false },
        yAxis: { type: 'value', show: false, min: 0 },
        series: [
          {
            type: 'line',
            showSymbol: false,
            smooth: 0.25,
            lineStyle: { color: '#22D3EE', width: 1.5, shadowColor: 'rgba(34, 211, 238, 0.4)', shadowBlur: 6 },
            areaStyle: {
              color: new echarts.graphic.LinearGradient(0, 0, 0, 1, [
                { offset: 0, color: 'rgba(34, 211, 238, 0.25)' },
                { offset: 1, color: 'rgba(34, 211, 238, 0.01)' },
              ]),
            },
            data: latestPoints,
          },
        ],
      })
    }
  }, [series, totalNow, maxRate])

  return (
    <div className="flex flex-col gap-2">
      <div className="grid grid-cols-1 sm:grid-cols-5 items-center gap-3">
        <div className="sm:col-span-3" ref={gaugeRef} style={{ width: '100%', height: '148px' }} />
        <div className="sm:col-span-2 flex flex-col gap-2 font-mono text-xs tabular-nums">
          <div className="rounded-md bg-[#090B10]/80 border border-[#1E293B] px-3 py-2">
            <div className="text-[10px] uppercase tracking-wider text-[#64748B]">Active</div>
            <div className="mt-0.5 text-sm font-semibold text-[#22D3EE]">{formatRate(totalNow)}</div>
          </div>
          <div className="rounded-md bg-[#090B10]/80 border border-[#1E293B] px-3 py-2">
            <div className="text-[10px] uppercase tracking-wider text-[#64748B]">Peak ({series.length} ifaces)</div>
            <div className="mt-0.5 text-sm font-semibold text-[#10B981]">{formatRate(peakRate)}</div>
          </div>
          <div className="rounded-md bg-[#090B10]/80 border border-[#1E293B] px-3 py-2">
            <div className="text-[10px] uppercase tracking-wider text-[#64748B]">Scale Max</div>
            <div className="mt-0.5 text-xs text-[#94A3B8]">
              {txEstimate > 0 ? `RX ${formatRate(rxEstimate)} · TX ${formatRate(txEstimate)}` : formatRate(maxRate)}
            </div>
          </div>
        </div>
      </div>
      <div ref={sparkRef} style={{ width: '100%', height: '38px' }} />
    </div>
  )
}
