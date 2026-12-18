import { useQuery } from '@tanstack/react-query'
import { Link } from 'react-router-dom'
import { api, severityClass, timeAgo } from '../api'
import styles from './Overview.module.css'
import { HourlyChart } from '../components/HourlyChart'

// SPEC §15 screen 1.
export function Overview() {
  const { data, error, isLoading } = useQuery({ queryKey: ['overview'], queryFn: api.overview, refetchInterval: 10_000 })
  const edition = useQuery({ queryKey: ['edition'], queryFn: api.edition, retry: false, staleTime: 300_000 })
  const monitors = useQuery({ queryKey: ['monitors'], queryFn: api.monitors, retry: false, refetchInterval: 30_000 })
  const isLite = edition.data?.edition === 'lite'

  if (isLoading) return <div className="page"><div className="cap">Loading…</div></div>
  if (error) return <div className="page"><div className="error">Could not load the overview: {error.message}</div></div>
  if (!data) return null

  const headline =
    data.openIncidents === 0 ? 'All quiet. No open incidents.'
      : data.pendingApprovals > 0 ? `${data.openIncidents} open incident${data.openIncidents > 1 ? 's' : ''}, ${data.pendingApprovals} waiting for you`
      : `${data.openIncidents} open incident${data.openIncidents > 1 ? 's' : ''}, contained automatically`

  const attackSeries = isLite
    ? data.attacks.series.filter(s => s.key === 'server').map(s => ({ ...s, label: 'SSH logins' }))
    : data.attacks.series
  const failedLogins = attackSeries.reduce((sum, s) => sum + s.counts.reduce((a, b) => a + b, 0), 0)
  const monitorsUp = monitors.data?.filter(m => m.enabled && m.status === 'up').length
  const monitorsDown = monitors.data?.filter(m => m.enabled && m.status === 'down').length ?? 0
  const monitorsTotal = monitors.data?.filter(m => m.enabled).length

  return (
    <div className="page">
      <div className={styles.headline}>
        <h1>{headline}</h1>
        <div className="sub">{isLite
          ? 'Your servers, monitors and attacks stopped — at a glance.'
          : `${data.serversTotal} servers and ${data.tenants} tenants under watch.`}</div>
      </div>

      <div className="stat-grid">
        <Stat tone={data.serversOnline === data.serversTotal ? 'ok' : 'warn'} label="Servers online"
          value={<>{data.serversOnline}<small> / {data.serversTotal}</small></>}
          sub={data.serversOnline === data.serversTotal ? 'Every agent is reporting' : `${data.serversTotal - data.serversOnline} not reporting`} />
        <Stat tone={data.pendingApprovals > 0 ? 'crit' : data.openIncidents > 0 ? 'warn' : 'ok'} label="Open incidents"
          value={data.openIncidents}
          sub={data.pendingApprovals > 0 ? `${data.pendingApprovals} need${data.pendingApprovals > 1 ? '' : 's'} your approval` : 'Nothing waiting for you'} />
        <Stat tone="info" label="Failed logins · 24 h" value={failedLogins.toLocaleString()}
          sub={failedLogins > 0 ? 'Blocked automatically by Kella' : 'No attack attempts seen'} />
        <Stat tone={(data.cveExposures ?? 0) > 0 ? 'crit' : 'ok'} label="CVE Watch"
          value={data.cveExposures ?? 0}
          sub={(data.cveExposures ?? 0) > 0 ? 'Known-exploited matches — update now' : 'No known-exploited matches'} />
        <Stat tone={monitorsDown > 0 ? 'crit' : 'ok'} label="Monitors up"
          value={monitors.data ? <>{monitorsUp}<small> / {monitorsTotal}</small></> : '—'}
          sub={monitors.data
            ? monitorsDown > 0 ? `${monitorsDown} monitor${monitorsDown > 1 ? 's' : ''} down` : monitorsUp === monitorsTotal ? 'All checks passing' : 'Waiting for first check'
            : 'Monitor status unavailable'} />
      </div>

      <section className={`panel ${styles.chartPanel}`}>
        <div className="panel-head"><h2>Attack attempts per hour</h2><span className="cap">Failed logins, last 24 h</span></div>
        <HourlyChart data={{ ...data.attacks, series: attackSeries }}
          mode="stacked" label="Failed logins per hour by service, oldest hour on the left"
          colors={isLite ? ['var(--chart-2)'] : ['var(--chart-1)', 'var(--chart-2)', 'var(--chart-3)']}
          empty="No failed logins in the last 24 hours." />
      </section>

      <section className="panel">
        <div className="panel-head"><h2>Open incidents</h2><Link to="/incidents" className="cap">See all</Link></div>
        {data.activeIncidents.length === 0 ? (
          <div className="empty">Nothing needs attention. Kella will alert you when something does.</div>
        ) : (
          <div className="table-wrap">
            <table>
              <thead><tr><th>Incident</th><th>What happened</th><th>Severity</th><th>Status</th><th>Opened</th></tr></thead>
              <tbody>
                {data.activeIncidents.map((i) => (
                  <tr key={i.id}>
                    <td><Link to={`/incidents/${i.id}`}>{i.number}</Link></td>
                    <td>{i.title}</td>
                    <td><span className={`pill ${severityClass[i.severity]}`}>{i.severity}</span></td>
                    <td>{i.status}</td>
                    <td className="cap">{timeAgo(i.openedAt)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </div>
  )
}

function Stat({ tone, label, value, sub }: {
  tone: 'ok' | 'warn' | 'crit' | 'info'; label: string; value: React.ReactNode; sub: string
}) {
  return (
    <div className={`stat-card ${tone}`}>
      <div className="stat-label">{label}</div>
      <div className="num stat-value">{value}</div>
      <div className="stat-sub">{sub}</div>
    </div>
  )
}
