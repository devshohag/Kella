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
  { key: 'cpuPct', label: 'CPU', meaning: 'Processor usage right now — sustained 90%+ means the server is overloaded' },
  { key: 'memPct', label: 'RAM', meaning: 'Memory usage right now — near 100% risks crashes and slowdowns' },
  { key: 'diskPct', label: 'Disk', meaning: 'Disk space used — near 100% stops logs, uploads and databases' },
] as const

/** Compact always-visible usage bars with a 24h sparkline per resource. */
export function ServerUsageBars({ serverId }: { serverId: string }) {
  const query = useQuery({
    queryKey: ['server-metrics', serverId],
    queryFn: () => api.serverMetrics(serverId),
    refetchInterval: 60_000,
  })
  const points = query.data ?? []
  if (!points.length) return <div className={styles.usageEmpty} title="CPU, RAM and disk usage will appear here once the agent reports metrics">No CPU/RAM/disk data yet</div>
  return (
    <div className={styles.usageBars}>
      {usageKeys.map(({ key, label, meaning }) => {
        const samples = points.flatMap(p => p[key] === null ? [] : [p[key] as number])
        if (!samples.length) return null
        const latest = samples[samples.length - 1]
        const pct = Math.max(0, Math.min(100, latest))
        const level = pct >= 90 ? 'crit' : pct >= 75 ? 'warn' : 'ok'
        const spark = samples.slice(-48)
        const line = spark.map((v, i) =>
          `${(i / Math.max(1, spark.length - 1)) * 72},${15 - (Math.max(0, Math.min(100, v)) / 100) * 14}`).join(' ')
        return (
          <div key={key} className={styles.usageRow} title={`${label}: ${meaning}. Line = last 24 hours.`}>
            <span className={styles.usageLabel}>{label}</span>
            <span role="img" aria-label={`${label} usage ${format.format(latest)} percent`} className={styles.usageTrack}>
              <span className={`${styles.usageFill} ${styles[level]}`} style={{ width: `${pct}%` }} />
            </span>
            <strong className={styles.usageValue}>{format.format(latest)}%</strong>
            {spark.length > 1 && (
              <svg viewBox="0 0 72 16" width="72" height="16" aria-hidden="true" className={styles.usageSpark}>
                <polyline points={line} fill="none" stroke="var(--info)" strokeWidth="1.5" />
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
