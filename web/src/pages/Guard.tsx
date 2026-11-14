import { useQuery } from '@tanstack/react-query'
import { Link } from 'react-router-dom'
import { api, severityClass, timeAgo } from '../api'
import styles from './Management.module.css'

export function Guard({ module }: { module: 'mail' | 'web' | 'voice' }) {
  const query = useQuery({ queryKey: ['guard', module], queryFn: () => api.guard(module), refetchInterval: 15_000 })
  const title = { mail: 'Mail Guard', web: 'Web Guard', voice: 'Voice Guard' }[module]
  const data = query.data
  const buckets = Array.from({ length: 24 }, (_, hour) => data?.events.filter(e => Math.floor((Date.now() - Date.parse(e.ts)) / 3_600_000) === 23 - hour).length ?? 0)
  const max = Math.max(1, ...buckets)
  return <div className="page"><div><h1>{title}</h1><p className="sub">Recent normalized events, affected customers and open incidents.</p></div>
    {query.error && <p className="error">{query.error.message}</p>}{query.isPending && <p className="cap">Loading activity…</p>}
    {data && <>
      <section className={`panel ${styles.stats}`}><div><strong>{data.servers.length}</strong>Servers with detected services</div><div><strong>{data.assets.length}</strong>Mapped assets</div><div><strong>{data.incidents.length}</strong>Active incidents</div></section>
      {module === 'mail' && <section className={`panel ${styles.scroll}`}>
        <h2>Mail setup</h2>
        <p className="cap">Configure a readable mail log on the agent and map mailboxes or domains to the correct server. Postfix bind addresses come from its active main configuration. SMTP egress may depend on routing, NAT and transport overrides.</p>
        <Link to="/tenants">Manage asset ownership</Link>
        {data.servers.length === 0 ? <p className="empty">No mail services detected yet.</p> :
          <table><thead><tr><th>Server</th><th>Detected</th><th>Postfix</th><th>Dovecot</th><th>Mail log</th><th>Login identity</th><th>Reported public IP</th><th>Configured SMTP bind</th><th>Mapped assets</th></tr></thead>
            <tbody>{data.servers.map(server => {
              const setup = server.mailSetup
              return <tr key={server.id}>
                <td>{server.name}</td>
                <td>{setup?.detected.filter(name => ['postfix', 'dovecot', 'exim'].includes(name)).join(', ') || '—'}</td>
                <td>{setup?.postfixVersion ?? 'Unreported'} · {setup?.postfixConfig ?? 'Unverified'}
                  <div className="cap">{setup?.postfixVersionStatus}</div></td>
                <td>{setup?.dovecotVersion ?? 'Unreported'} · {setup?.dovecotConfig ?? 'Unverified'}
                  <div className="cap">{setup?.dovecotVersionStatus}</div></td>
                <td>{setup?.logSource ?? 'Unverified'}</td>
                <td>{setup?.authIdentityObservedAt ? timeAgo(setup.authIdentityObservedAt) : 'No recent evidence'}</td>
                <td className="mono">{setup?.reportedPublicIp ?? 'Unreported'}</td>
                <td className="mono">{[setup?.smtpBindV4, setup?.smtpBindV6].filter(Boolean).join(', ') || 'Unverified'}</td>
                <td>{data.assets.filter(asset => asset.serverId === server.id).length}</td>
              </tr>
            })}</tbody>
          </table>}
      </section>}
      <section className="panel"><h2>Event activity over 24 hours</h2>
        {data.events.length ? <div className={styles.chart} role="img" aria-label="Events per hour, oldest to newest">{buckets.map((count, i) => <div key={i} className={styles.bar} style={{ height: `${Math.max(2, count / max * 100)}%` }} title={`${23 - i} hours ago: ${count} events`} />)}</div> : <p className="empty">No {module} events received in the last 24 hours.</p>}
        <p className="cap">Based on the latest {data.events.length} events, up to 200. Oldest hour on the left.</p>
      </section>
      <section className="panel"><h2>Active incidents</h2>{!data.incidents.length && <p className="empty">No active incidents.</p>}<table><tbody>{data.incidents.map(i => <tr key={i.id}><td><Link to={`/incidents/${i.id}`}>INC-{i.number}</Link></td><td>{i.title}</td><td><span className={`pill ${severityClass[i.severity]}`}>{i.severity}</span></td><td>{i.status}</td></tr>)}</tbody></table></section>
      {module === 'mail' && <section className="panel"><h2>Sending IP reputation</h2>{!data.reputation.length && <p className="empty">No reputation checks recorded yet.</p>}<table><tbody>{data.reputation.map(r => <tr key={r.id}><td className="mono">{r.ip}</td><td><span className={`pill ${r.listed ? 'crit' : 'ok'}`}>{r.listed ? 'Listed' : 'Not listed'}</span></td><td>{timeAgo(r.updatedAt)}</td></tr>)}</tbody></table></section>}
      <section className={`panel ${styles.scroll}`}><h2>Recent events</h2><table><thead><tr><th>When</th><th>Event</th><th>Source</th><th>Details</th></tr></thead><tbody>{data.events.map(e => <tr key={e.id}><td>{timeAgo(e.ts)}</td><td>{e.type}</td><td className="mono">{e.sourceIp ?? '—'}</td><td>{Object.entries(e.attrs).map(([k,v]) => `${k}: ${v}`).join(' · ')}</td></tr>)}</tbody></table></section>
    </>}
  </div>
}
