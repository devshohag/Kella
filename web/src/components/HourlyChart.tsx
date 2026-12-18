import type { HourlyActivity } from '../api'
import styles from './HourlyChart.module.css'

/** Hourly bars drawn like the design screens: gridlines, k-scaled axis, hour labels and a legend. */
export function HourlyChart({ data, colors, mode, label, empty }: {
  data: HourlyActivity
  colors: string[]
  mode: 'stacked' | 'grouped'
  label: string
  empty: string
}) {
  const W = 960, H = 252, pl = 46, pr = 18, pb = 28, top = 34
  const hours = data.series[0]?.counts.length ?? 24
  const totals = Array.from({ length: hours }, (_, i) => data.series.reduce((sum, s) => sum + s.counts[i], 0))
  const peak = mode === 'stacked' ? Math.max(0, ...totals) : Math.max(0, ...data.series.flatMap(s => s.counts))
  if (totals.every(t => t === 0)) return <p className="empty">{empty}</p>

  const max = niceMax(peak)
  const ticks = [0, max / 4, max / 2, (max * 3) / 4, max]
  const y = (v: number) => H - pb - (v / max) * (H - pb - top)
  const bw = (W - pl - pr) / hours
  const start = Date.parse(data.start)
  const hourLabel = (i: number) => new Date(start + i * 3_600_000).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', hour12: false })
  const peakHour = mode === 'stacked' ? totals.indexOf(peak)
    : Math.max(...data.series.map(s => s.counts.indexOf(peak)))
  const peakX = pl + peakHour * bw + bw / 2
  const peakLabelX = Math.min(Math.max(peakX, pl + 36), W - pr - 36)
  const peakLabelY = Math.max(20, y(peak) - 10)

  return <figure className={styles.figure}>
    <div className={styles.legend}>
      {data.series.map((s, i) => <span key={s.key}><i style={{ background: colors[i] }} />{s.label}</span>)}
    </div>
    <svg viewBox={`0 0 ${W} ${H}`} className={styles.svg} role="img" aria-label={label}>
      {ticks.map(v => <g key={v}>
        <line x1={pl} x2={W - pr} y1={y(v)} y2={y(v)} className={styles.grid} />
        <text x={pl - 8} y={y(v) + 4} textAnchor="end" className={styles.axis}>{format(v)}</text>
      </g>)}
      {Array.from({ length: hours }, (_, i) => {
        const x = pl + i * bw
        const tip = `${hourLabel(i)} · ${data.series.map(s => `${s.label}: ${s.counts[i].toLocaleString()}`).join(' · ')}`
        let bars
        if (mode === 'stacked') {
          let base = H - pb
          const w = Math.min(bw - 8, 30)
          bars = data.series.map((s, k) => {
            const h = H - pb - y(s.counts[i])
            base -= h
            return <rect key={s.key} x={x + (bw - w) / 2} y={base} width={w} height={h} rx={2} fill={colors[k]} />
          })
        } else {
          const w = (bw - 6) / data.series.length
          bars = data.series.map((s, k) => <rect key={s.key} x={x + 3 + k * w} y={y(s.counts[i])} width={w - 1}
            height={H - pb - y(s.counts[i])} fill={colors[k]} />)
        }
        return <g key={i}>
          <title>{tip}</title>
          {bars}
          {i % 4 === 0 && <text x={x + bw / 2} y={H - 6} textAnchor="middle" className={styles.axis}>{hourLabel(i)}</text>}
        </g>
      })}
      <g>
        <rect x={peakLabelX - 34} y={peakLabelY - 17} width={68} height={22} rx={11} className={styles.peakBg} />
        <text x={peakLabelX} y={peakLabelY - 2} textAnchor="middle" className={styles.peak}>Peak {format(peak)}</text>
      </g>
    </svg>
  </figure>
}

/** Rounds the top of the axis so that each of the four gridline steps is 1, 2, 2.5 or 5 times a power of ten. */
function niceMax(v: number) {
  if (v <= 4) return 4
  const raw = v / 4
  const power = 10 ** Math.floor(Math.log10(raw))
  const step = [1, 2, 2.5, 5, 10].map(m => m * power).find(m => m >= raw) ?? 10 * power
  return step * 4
}

function format(v: number) {
  return v >= 1000 ? `${+(v / 1000).toFixed(1)}k` : `${Math.round(v)}`
}
