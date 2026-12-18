import { useQuery } from '@tanstack/react-query'
import { useState } from 'react'
import { api } from '../api'
import styles from './Servers.module.css'

const metrics = [
  { key: 'cpuPct', label: 'CPU', unit: '%', scale: 100, divisor: 1 },
  { key: 'memPct', label: 'Memory', unit: '%', scale: 100, divisor: 1 },
  { key: 'diskPct', label: 'Disk', unit: '%', scale: 100, divisor: 1 },
  { key: 'load1', label: 'Load (1 min)', unit: '', scale: 0, divisor: 1 },
  { key: 'uptimeSec', label: 'Uptime', unit: ' h', scale: 0, divisor: 3600 },
] as const

const format = new Intl.NumberFormat(undefined, { maximumFractionDigits: 2 })
const dayMs = 24 * 60 * 60 * 1000

const usageKeys = [
  { key: 'cpuPct', label: 'CPU' },
  { key: 'memPct', label: 'RAM' },
  { key: 'diskPct', label: 'Disk' },
] as const

/** Compact always-visible usage bars with a 24h sparkline per resource. */
export function ServerUsageBars({ serverId }: { serverId: string }) {
  const query = useQuery({
    queryKey: ['server-metrics', serverId],
    queryFn: () => api.serverMetrics(serverId),
    refetchInterval: 60_000,
  })
  const points = query.data ?? []
  if (!points.length) return null
  return (
    <div style={{ display: 'grid', gap: 5, margin: '8px 0', maxWidth: 340 }}>
      {usageKeys.map(({ key, label }) => {
        const samples = points.flatMap(p => p[key] === null ? [] : [p[key] as number])
        if (!samples.length) return null
        const latest = samples[samples.length - 1]
        const pct = Math.max(0, Math.min(100, latest))
        const color = pct >= 90 ? 'var(--crit)' : pct >= 75 ? 'var(--warn)' : 'var(--ok)'
        const spark = samples.slice(-48)
        const line = spark.map((v, i) =>
          `${(i / Math.max(1, spark.length - 1)) * 72},${15 - (Math.max(0, Math.min(100, v)) / 100) * 14}`).join(' ')
        return (
          <div key={key} style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
            <span className="cap" style={{ width: 34, flex: 'none' }}>{label}</span>
            <span role="img" aria-label={`${label} ${format.format(latest)} percent`}
              style={{ flex: 1, height: 8, borderRadius: 999, background: 'var(--line-soft, #edf0f3)', overflow: 'hidden' }}>
              <span style={{ display: 'block', height: '100%', width: `${pct}%`, background: color, borderRadius: 999 }} />
            </span>
            <strong style={{ width: 52, flex: 'none', fontSize: 13 }}>{format.format(latest)}%</strong>
            {spark.length > 1 && (
              <svg viewBox="0 0 72 16" width="72" height="16" aria-hidden="true" style={{ flex: 'none' }}>
                <polyline points={line} fill="none" stroke="var(--info, #2f5bea)" strokeWidth="1.5" />
              </svg>
            )}
          </div>
        )
      })}
    </div>
  )
}

export function ServerMetrics({ serverId }: { serverId: string }) {
  const [open, setOpen] = useState(false)
  const query = useQuery({
    queryKey: ['server-metrics', serverId],
    queryFn: () => api.serverMetrics(serverId),
    enabled: open,
    refetchInterval: open ? 60_000 : false,
  })
  const packageUpdates = useQuery({
    queryKey: ['server-package-updates', serverId],
    queryFn: () => api.serverPackageUpdates(serverId),
    enabled: open,
  })
  const points = query.data ?? []
  const end = query.dataUpdatedAt
  const start = end - dayMs

  return <details onToggle={event => setOpen(event.currentTarget.open)}>
    <summary>Host metrics and updates</summary>
    {open && query.isPending && <p role="status">Loading metrics…</p>}
    {open && query.isError && <p role="alert">Could not load metrics. <button className="btn" onClick={() => query.refetch()}>Retry</button></p>}
    {open && query.isSuccess && points.length === 0 && <p>No metrics received in the past 24 hours.</p>}
    {open && points.length > 0 && <>
      <p className="cap">Past 24 hours</p>
      <div className={styles.metricGrid}>
        {metrics.map(({ key, label, unit, scale, divisor }) => {
          const samples = points.flatMap(point => {
            const value = point[key]
            return value === null ? [] : [{ ts: Date.parse(point.ts), value: value / divisor }]
          })
          const latest = samples.at(-1)
          const max = scale || Math.max(1, ...samples.map(sample => sample.value))
          return <figure className={styles.metricChart} key={key}>
            <figcaption>{label} <strong>{latest ? format.format(latest.value) + unit : 'Unavailable'}</strong></figcaption>
            {latest && <svg viewBox="0 0 240 48" role="img" aria-label={`${label} samples over the past 24 hours`}>
              {samples.map(({ ts, value }, index) =>
                <circle key={index} cx={2 + 236 * Math.max(0, Math.min(1, (ts - start) / dayMs))}
                  cy={46 - 44 * (value / max)} r="1.5" />)}
            </svg>}
          </figure>
        })}
      </div>
    </>}
    {open && packageUpdates.isPending && <p role="status">Loading package update counts…</p>}
    {open && packageUpdates.isError && <p role="alert">Could not load package update counts.</p>}
    {open && packageUpdates.isSuccess && (packageUpdates.data
      ? <p>{packageUpdates.data.total} package updates · {packageUpdates.data.security} security<br />
          <time className="cap" dateTime={packageUpdates.data.ts}>{new Date(packageUpdates.data.ts).toLocaleString()}</time></p>
      : <p>No package update counts reported.</p>)}
  </details>
}
