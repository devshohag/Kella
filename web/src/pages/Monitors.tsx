import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useState } from 'react'
import { api, timeAgo, type Monitor } from '../api'

function History({ id }: { id: string }) {
  const history = useQuery({ queryKey: ['monitorHistory', id], queryFn: () => api.monitorHistory(id) })
  if (history.isPending) return <p className="cap">Loading history…</p>
  if (history.error) return <p role="alert">{history.error.message}</p>
  const checks = history.data.checks.slice(-90)
  return (
    <div>
      <div className="cap">
        {history.data.uptimePct === null ? 'No checks yet' : `${history.data.uptimePct}% uptime, last 7 days`}
      </div>
      <div aria-hidden="true" style={{ display: 'flex', gap: 2, marginTop: 6 }}>
        {checks.map((c, i) => (
          <span key={i} title={`${new Date(c.ts).toLocaleString()} ${c.ok ? 'up' : c.error ?? 'down'}`}
            style={{ width: 6, height: 18, borderRadius: 2, background: c.ok ? 'var(--ok, #2e9e5b)' : 'var(--crit, #d33)' }} />
        ))}
      </div>
      <div className="cap" style={{ marginTop: 10 }}>
        Response time (last {checks.length} checks)
        {checks.some(c => c.latencyMs !== null) &&
          ` · avg ${Math.round(checks.reduce((a, c) => a + (c.latencyMs ?? 0), 0) / Math.max(1, checks.filter(c => c.latencyMs !== null).length))} ms`}
      </div>
      <div aria-hidden="true" style={{ display: 'flex', gap: 2, marginTop: 6, alignItems: 'flex-end', height: 44 }}>
        {checks.map((c, i) => {
          const max = Math.max(100, ...checks.map(x => x.latencyMs ?? 0))
          const h = c.latencyMs === null ? 3 : Math.max(3, Math.round(42 * c.latencyMs / max))
          return <span key={i} title={`${new Date(c.ts).toLocaleString()} ${c.latencyMs ?? '—'} ms`}
            style={{ width: 6, height: h, borderRadius: 2, background: c.ok ? 'var(--accent, #2f5bea)' : 'var(--crit, #d33)' }} />
        })}
      </div>
    </div>
  )
}

/** 30-day uptime strip: one segment per day, grey = no retained data. */
function UptimeStrip({ monitor }: { monitor: Monitor }) {
  if (!monitor.days?.length) return null
  return (
    <div style={{ marginTop: 6 }}>
      <div role="img" aria-label={`Daily uptime, last 30 days${monitor.uptimePct30d === null ? '' : `, ${monitor.uptimePct30d}% overall`}`}
        style={{ display: 'flex', gap: 2, maxWidth: 320 }}>
        {monitor.days.map(d => (
          <span key={d.date} title={d.checks === 0 ? `${d.date} · no data`
            : `${d.date} · ${d.uptimePct}% uptime · ${d.failures} failed of ${d.checks} checks`}
            style={{
              flex: 1, height: 18, borderRadius: 2, minWidth: 3,
              background: d.checks === 0 ? 'var(--line, #d6dde5)'
                : d.failures === 0 ? 'var(--ok, #1c9c74)'
                : (d.uptimePct ?? 0) >= 90 ? 'var(--warn, #e08a0b)' : 'var(--crit, #d7263d)',
            }} />
        ))}
      </div>
      <div className="cap" style={{ display: 'flex', justifyContent: 'space-between', maxWidth: 320, marginTop: 2 }}>
        <span>30 days ago</span><span>today</span>
      </div>
    </div>
  )
}

function MonitorRow({ monitor }: { monitor: Monitor }) {
  const queryClient = useQueryClient()
  const [open, setOpen] = useState(false)
  const [now] = useState(() => Date.now())
  const [pingUrl, setPingUrl] = useState<string | null>(monitor.pingUrl)
  const invalidate = () => queryClient.invalidateQueries({ queryKey: ['monitors'] })
  const remove = useMutation({ mutationFn: () => api.deleteMonitor(monitor.id), onSuccess: invalidate })
  const toggle = useMutation({
    mutationFn: () => api.updateMonitor(monitor.id, {
      name: monitor.name, kind: monitor.kind, target: monitor.target || null, port: monitor.port,
      intervalSec: monitor.intervalSec, graceSec: monitor.graceSec,
      enabled: !monitor.enabled, showOnStatusPage: monitor.showOnStatusPage,
    }),
    onSuccess: invalidate,
  })
  const maintenance = useMutation({
    mutationFn: (minutes: number) => api.pauseMonitor(monitor.id, minutes),
    onSuccess: invalidate,
  })
  const regenerate = useMutation({
    mutationFn: () => api.regeneratePingToken(monitor.id),
    onSuccess: (m) => setPingUrl(m.pingUrl),
  })
  const expiry = (label: string, value: string | null) => value && (
    <span> · {label} expires {new Date(value).toLocaleDateString()}</span>
  )
  return (
    <tr>
      <td>
        <strong>{monitor.name}</strong>
        <div className="cap">
          {monitor.kind === 'heartbeat' ? `heartbeat every ${monitor.intervalSec}s + ${monitor.graceSec}s grace`
            : `${monitor.target}${monitor.port ? `:${monitor.port}` : ''} · every ${monitor.intervalSec}s`}
          {expiry('SSL', monitor.sslExpiresAt)}{expiry('Domain', monitor.domainExpiresAt)}
          {monitor.keyword && <span> · keyword {monitor.keywordMustContain ? 'must contain' : 'must not contain'} “{monitor.keyword}”</span>}
          {monitor.responseTimeThresholdMs && <span> · slow over {monitor.responseTimeThresholdMs} ms</span>}
          {monitor.pausedUntil && new Date(monitor.pausedUntil).getTime() > now &&
            <span> · maintenance until {new Date(monitor.pausedUntil).toLocaleString()}</span>}
        </div>
        {pingUrl && <div className="cap">Ping URL: <code>{window.location.origin}{pingUrl}</code></div>}
        <UptimeStrip monitor={monitor} />
        {open && <History id={monitor.id} />}
      </td>
      <td><span className={`pill ${monitor.status === 'up' ? 'ok' : monitor.status === 'down' ? 'crit' : ''}`}>
        {!monitor.enabled ? 'paused'
          : monitor.pausedUntil && new Date(monitor.pausedUntil).getTime() > now ? 'maintenance'
          : monitor.status}</span></td>
      <td>
        {monitor.uptimePct30d === null
          ? <span className="cap">no data yet</span>
          : <strong style={{ fontSize: 16, color: monitor.uptimePct30d >= 99 ? 'var(--ok-ink)' : monitor.uptimePct30d >= 95 ? 'var(--warn-ink)' : 'var(--crit-ink)' }}>
              {monitor.uptimePct30d}%</strong>}
        <div className="cap">last 30 days</div>
      </td>
      <td className="cap">
        {monitor.lastCheckedAt ? timeAgo(monitor.lastCheckedAt) : 'never'}
        {monitor.lastError && <div>{monitor.lastError}</div>}
      </td>
      <td>{monitor.lastLatencyMs === null ? <span className="cap">—</span>
        : <span>{monitor.lastLatencyMs} ms{monitor.lastStatusCode && <span className="cap"> · HTTP {monitor.lastStatusCode}</span>}</span>}</td>
      <td><div className="actions">
        <button className="btn" onClick={() => setOpen(!open)}>{open ? 'Hide history' : 'History'}</button><button className="btn" disabled={toggle.isPending} onClick={() => toggle.mutate()}>
          {monitor.enabled ? 'Disable' : 'Enable'}</button>
        {monitor.pausedUntil && new Date(monitor.pausedUntil).getTime() > now
          ? <button className="btn" disabled={maintenance.isPending} onClick={() => maintenance.mutate(0)}>End maintenance</button>
          : <button className="btn" disabled={maintenance.isPending} onClick={() => maintenance.mutate(60)}>Maintenance 1h</button>}{monitor.kind === 'heartbeat' && (
          <button className="btn" disabled={regenerate.isPending} onClick={() => regenerate.mutate()}>New ping URL</button>
        )}<button className="btn danger" disabled={remove.isPending}
          onClick={() => { if (confirm(`Delete monitor ${monitor.name}?`)) remove.mutate() }}>Delete</button></div>
        {(remove.error || toggle.error || regenerate.error) &&
          <p role="alert">{(remove.error ?? toggle.error ?? regenerate.error)?.message}</p>}
      </td>
    </tr>
  )
}

function StatusPageSettings() {
  const queryClient = useQueryClient()
  const settings = useQuery({ queryKey: ['statusPage'], queryFn: api.statusPage })
  const [slug, setSlug] = useState('')
  const [title, setTitle] = useState('')
  const [enabled, setEnabled] = useState(false)
  const [loaded, setLoaded] = useState(false)
  if (settings.data && !loaded) {
    setSlug(settings.data.slug ?? ''); setTitle(settings.data.title); setEnabled(settings.data.enabled); setLoaded(true)
  }
  const save = useMutation({
    mutationFn: () => api.saveStatusPage({ slug, title, enabled }),
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ['statusPage'] }),
  })
  return (
    <section className="panel">
      <div className="panel-head"><h2>Public status page</h2>
        <span className="cap">Shows monitor names, status and uptime only</span></div>
      <div className="form-grid">
        <label className="field">Slug <input value={slug} onChange={e => setSlug(e.target.value)} placeholder="my-company" /></label>
        <label className="field">Title <input value={title} onChange={e => setTitle(e.target.value)} placeholder="Status" /></label>
        <label><input type="checkbox" checked={enabled} onChange={e => setEnabled(e.target.checked)} /> Enabled</label>
        <button className="btn primary" disabled={save.isPending || !slug} onClick={() => save.mutate()}>Save status page</button>
        {enabled && slug && <a href={`/status/${slug}`} target="_blank" rel="noreferrer">Open public page</a>}
      </div>
      {save.error && <p role="alert" style={{ marginTop: 14 }}>{save.error.message}</p>}
      {save.isSuccess && <p role="status" style={{ marginTop: 14 }}>Saved.</p>}
    </section>
  )
}

export function Monitors() {
  const queryClient = useQueryClient()
  const monitors = useQuery({ queryKey: ['monitors'], queryFn: api.monitors, refetchInterval: 30_000 })
  const [name, setName] = useState('')
  const [kind, setKind] = useState('http')
  const [target, setTarget] = useState('')
  const [port, setPort] = useState('443')
  const [interval, setIntervalSec] = useState('300')
  const [keyword, setKeyword] = useState('')
  const [keywordMustContain, setKeywordMustContain] = useState(true)
  const [threshold, setThreshold] = useState('')
  const [created, setCreated] = useState<Monitor | null>(null)
  const create = useMutation({
    mutationFn: () => api.createMonitor({
      name, kind, target: kind === 'heartbeat' ? null : target,
      port: kind === 'tcp' ? Number(port) : null,
      intervalSec: Number(interval), graceSec: 300, enabled: true, showOnStatusPage: true,
      keyword: kind === 'http' && keyword ? keyword : null, keywordMustContain,
      responseTimeThresholdMs: kind === 'http' && threshold ? Number(threshold) : null,
    }),
    onSuccess: (m) => {
      setCreated(m); setName(''); setTarget('')
      queryClient.invalidateQueries({ queryKey: ['monitors'] })
      queryClient.invalidateQueries({ queryKey: ['plan'] })
    },
  })
  return (
    <div className="page">
      <div>
        <h1>Monitors</h1>
        <div className="sub">Uptime, TCP ports and cron heartbeats, checked from Kella. Three failed checks in a row open an incident and alert you.</div>
      </div>
      <section className="panel">
        <div className="panel-head"><h2>Add a monitor</h2></div>
        <div className="form-grid">
          <label className="field">Name <input value={name} onChange={e => setName(e.target.value)} placeholder="Main website" /></label>
          <label className="field">Kind <select value={kind} onChange={e => setKind(e.target.value)}>
            <option value="http">Website (HTTP/HTTPS)</option>
            <option value="tcp">TCP port</option>
            <option value="heartbeat">Cron heartbeat</option>
          </select></label>
          {kind !== 'heartbeat' && (
            <label className="field wide">{kind === 'http' ? 'URL' : 'Host'} <input value={target} onChange={e => setTarget(e.target.value)}
              placeholder={kind === 'http' ? 'https://example.com' : 'example.com'} size={32} /></label>
          )}
          {kind === 'tcp' && <label className="field narrow">Port <input value={port} onChange={e => setPort(e.target.value)} size={6} /></label>}
          <label className="field narrow">Every (seconds) <input value={interval} onChange={e => setIntervalSec(e.target.value)} size={8} /></label>
          {kind === 'http' && <>
            <label className="field">Keyword (optional) <input value={keyword} onChange={e => setKeyword(e.target.value)} placeholder="e.g. Add to cart" /></label>
            <label className="field">Keyword rule <select value={keywordMustContain ? 'contains' : 'not-contains'}
              onChange={e => setKeywordMustContain(e.target.value === 'contains')}>
              <option value="contains">Page must contain it</option>
              <option value="not-contains">Page must not contain it</option>
            </select></label>
            <label className="field narrow">Slow over (ms, optional) <input value={threshold} inputMode="numeric"
              onChange={e => setThreshold(e.target.value)} placeholder="2000" size={8} /></label>
          </>}
          <button className="btn primary" disabled={create.isPending || !name || (kind !== 'heartbeat' && !target)}
            onClick={() => create.mutate()}>Add monitor</button>
        </div>
        {create.error && <p role="alert" style={{ marginTop: 14 }}>{create.error.message}</p>}
        {created?.pingUrl && (
          <p role="status" style={{ marginTop: 14 }}>
            Ping this URL from your cron job: <code>{window.location.origin}{created.pingUrl}</code> (shown once)
          </p>
        )}
      </section>
      <section className="panel">
        <div className="panel-head"><h2>Your monitors</h2></div>
        {monitors.isPending && <div className="empty">Loading monitors…</div>}
        {monitors.error && <div className="error">{monitors.error.message}</div>}
        {monitors.data?.length === 0 && <div className="empty">No monitors yet. Add your first website above.</div>}
        {!!monitors.data?.length && (
          <div className="table-wrap"><table>
            <thead><tr><th>Monitor</th><th>Status</th><th>Uptime</th><th>Last check</th><th>Response</th><th>Actions</th></tr></thead>
            <tbody>{monitors.data.map(m => <MonitorRow key={m.id} monitor={m} />)}</tbody>
          </table></div>
        )}
      </section>
      <BlacklistSection />
      <StatusPageSettings />
    </div>
  )
}

function BlacklistSection() {
  const queryClient = useQueryClient()
  const data = useQuery({ queryKey: ['blacklist'], queryFn: api.blacklist })
  const check = useMutation({
    mutationFn: api.checkBlacklist,
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ['blacklist'] }),
  })
  return (
    <section className="panel">
      <div className="panel-head"><h2>IP blacklist</h2>
        <span className="cap">DNSBL listing checks for your server IPs, every 15 minutes</span></div>
      <div>
        <button className="btn" disabled={check.isPending} onClick={() => check.mutate()}>
          {check.isPending ? 'Checking…' : 'Check now'}</button>
        {check.error && <p role="alert">{check.error.message}</p>}
        {data.isPending && <p className="cap">Loading blacklist status…</p>}
        {data.error && <p role="alert">{data.error.message}</p>}
        {data.data && data.data.reputations.length === 0 && data.data.servers.length === 0 &&
          <p className="cap">No checks yet. Add a server first, then check now.</p>}
        {data.data && data.data.reputations.length === 0 && data.data.servers.length > 0 &&
          <p className="cap">No checks yet for {data.data.servers.map(s => s.ip ? `${s.name} (${s.ip})` : `${s.name} (no public IP reported yet)`).join(', ')}. Press Check now to run the first check.</p>}
        {!!data.data?.reputations.length && (
          <div className="table-wrap"><table>
            <thead><tr><th>IP</th><th>Blacklists</th><th>Since</th><th>Last checked</th></tr></thead>
            <tbody>
              {data.data.reputations.map(r => (
                <tr key={r.ip}>
                  <td><strong>{r.ip}</strong>
                    {data.data!.servers.filter(s => s.ip === r.ip).map(s =>
                      <div key={s.id} className="cap">{s.name}</div>)}
                  </td>
                  <td>
                    <span className={`pill ${r.listedCount > 0 ? 'crit' : 'ok'}`}
                      style={{ fontSize: 13.5, fontWeight: 700 }}>
                      {r.listedCount}/{r.sourceCount} listed</span>
                    {r.sources.length > 0 && (
                      <details style={{ marginTop: 6 }}>
                        <summary className="cap" style={{ cursor: 'pointer' }}>
                          {r.listedCount > 0
                            ? `Listed on ${r.sources.filter(s => s.status === 'listed').map(s => s.source).join(', ')}`
                            : 'Show lists checked'}
                        </summary>
                        <ul style={{ margin: '6px 0 0', paddingLeft: 18 }}>
                          {r.sources.map(s => (
                            <li key={s.source} className="cap">
                              {s.source} · <span className={`pill ${s.status === 'listed' ? 'crit' : s.status === 'not-listed' ? 'ok' : 'warn'}`}>
                                {s.status.replaceAll('-', ' ')}{s.returnCode ? ` (${s.returnCode})` : ''}</span>
                              {' '}· {timeAgo(s.lastSeenAt)}
                            </li>
                          ))}
                        </ul>
                      </details>
                    )}
                  </td>
                  <td className="cap">{r.listedSince ? timeAgo(r.listedSince) : '—'}</td>
                  <td className="cap">{timeAgo(r.lastChecked)}</td></tr>
              ))}
            </tbody>
          </table></div>
        )}
        {!!data.data?.history.length && (
          <details>
            <summary>Verdict history</summary>
            <ul>
              {data.data.history.slice(0, 30).map((h, i) => (
                <li key={i} className="cap">{h.ip} · {h.source} · {h.status}
                  {h.returnCode ? ` (${h.returnCode})` : ''} · {timeAgo(h.lastSeenAt)}</li>
              ))}
            </ul>
          </details>
        )}
      </div>
    </section>
  )
}

export function PublicStatusPage({ slug }: { slug: string }) {
  const status = useQuery({ queryKey: ['publicStatus', slug], queryFn: () => api.publicStatus(slug), refetchInterval: 60_000 })
  if (status.isPending) return <div className="page"><div className="cap">Loading status…</div></div>
  if (status.error || !status.data) return <div className="page"><h1>Status page not found</h1></div>
  const allUp = status.data.monitors.every(m => m.status !== 'down')
  return (
    <div className="page">
      <h1>{status.data.title}</h1>
      <div className="sub">{allUp ? 'All systems operational.' : 'Some systems are down.'} Updated {timeAgo(status.data.updatedAt)}.</div>
      <section className="panel">
        <table>
          <thead><tr><th>Service</th><th>Status</th><th>Uptime (30 days)</th></tr></thead>
          <tbody>
            {status.data.monitors.map(m => (
              <tr key={m.name}><td>{m.name}</td>
                <td><span className={`pill ${m.status === 'up' ? 'ok' : m.status === 'down' ? 'crit' : ''}`}>{m.status}</span></td>
                <td>{m.uptimePct === null ? '—' : `${m.uptimePct}%`}</td></tr>
            ))}
          </tbody>
        </table>
      </section>
    </div>
  )
}
