import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Link, useParams, useSearchParams } from 'react-router-dom'
import { api, severityClass, timeAgo } from '../api'

export function Incidents() {
  const [params] = useSearchParams()
  const serverId = params.get('serverId') ?? undefined
  const { data, error } = useQuery({ queryKey: ['incidents', serverId],
    queryFn: () => api.incidents(undefined, undefined, serverId), refetchInterval: 10_000 })
  return (
    <div className="page">
      <h1>Incidents</h1>
      {serverId && <Link to="/incidents">View all incidents</Link>}
      <section className="panel">
        {error && <div className="error">Could not load incidents: {error.message}</div>}
        {data?.length === 0 && <div className="empty">No incidents yet.</div>}
        {!!data?.length && (
          <table>
            <thead><tr><th>Incident</th><th>What happened</th><th>Severity</th><th>Status</th><th>Opened</th></tr></thead>
            <tbody>
              {data.map((i) => (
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
        )}
      </section>
    </div>
  )
}

// SPEC §15 screen 2 (Incident detail: timeline, impact, top source IPs, actions & approval)
export function IncidentDetail() {
  const { id = '' } = useParams()
  const qc = useQueryClient()
  const session = useQuery({ queryKey: ['me'], queryFn: api.me })
  const canRespond = ['Owner', 'Admin', 'Responder'].includes(session.data?.role ?? '')
  const canAudit = ['Owner', 'Admin'].includes(session.data?.role ?? '')
  const { data, error } = useQuery({ queryKey: ['incident', id], queryFn: () => api.incident(id), refetchInterval: 5_000 })
  const approve = useMutation({
    mutationFn: ({ actionId, destructive }: { actionId: string; destructive: boolean }) =>
      api.approveAction(actionId, destructive),
    onSuccess: () => qc.invalidateQueries({ queryKey: ['incident', id] }),
  })
  const mailRemediation = useMutation({
    mutationFn: ({ actionId, kind, queueId }: { actionId: string; kind: string; queueId?: string }) =>
      api.requestMailRemediation(actionId, kind, queueId),
    onSuccess: () => qc.invalidateQueries({ queryKey: ['incident', id] }),
  })
  const waf = useMutation({
    mutationFn: ({ assetId, mode }: { assetId: string; mode: string }) => api.requestSiteWaf(id, assetId, mode),
    onSuccess: () => qc.invalidateQueries({ queryKey: ['incident', id] }),
  })
  const voice = useMutation({
    mutationFn: (actionId?: string) => actionId ? api.requestVoiceRestore(actionId) : api.requestVoiceRestriction(id),
    onSuccess: () => qc.invalidateQueries({ queryKey: ['incident', id] }),
  })
  const siteFile = useMutation({
    mutationFn: ({ target, restore }: { target: string; restore: boolean }) => api.requestSiteFileAction(target, restore),
    onSuccess: () => qc.invalidateQueries({ queryKey: ['incident', id] }),
  })
  const release = useMutation({
    mutationFn: ({ id, kind }: { id: string; kind: string }) => kind === 'hold_sender' ? api.releaseAction(id) : api.revertAction(id),
    onSuccess: () => qc.invalidateQueries({ queryKey: ['incident', id] }),
  })
  const reject = useMutation({
    mutationFn: api.rejectAction,
    onSettled: () => qc.invalidateQueries({ queryKey: ['incident', id] }),
  })

  if (error) return <div className="page"><div className="error">Could not load the incident: {error.message}</div></div>
  if (!data) return <div className="page"><div className="cap">Loading…</div></div>

  const pending = data.actions.filter((a) => a.status === 'PendingApproval')
  const done = data.actions.filter((a) => a.status !== 'PendingApproval')

  // Extract source IPs and Mailboxes from findings evidence
  const sourceIps = new Set<string>()
  const mailboxes = new Set<string>()
  data.findings.forEach((f) => {
    if (f.evidence?.sourceIp) sourceIps.add(f.evidence.sourceIp)
    if (f.evidence?.sender) mailboxes.add(f.evidence.sender)
    if (f.evidence?.mailbox) mailboxes.add(f.evidence.mailbox)
    if (f.evidence?.lastUser) mailboxes.add(f.evidence.lastUser)
  })

  return (
    <div className="page">
      <div>
        <div style={{ display: 'flex', gap: 8, marginBottom: 10 }}>
          <span className={`pill ${severityClass[data.incident.severity]}`}>{data.incident.severity}</span>
          <span className="pill info">{data.incident.status}</span>
        </div>
        <h1>{data.incident.title}</h1>
        <div className="sub">{data.incident.number}. Opened {timeAgo(data.incident.openedAt)}. {data.summary}</div>
        {data.webSiteId && data.incident.status !== 'Resolved' && canAudit && <div>
          <button className="btn" disabled={waf.isPending} onClick={() => waf.mutate({ assetId: data.webSiteId!, mode: 'challenge' })}>Request Cloudflare challenge</button>
          <button className="btn" disabled={waf.isPending} onClick={() => waf.mutate({ assetId: data.webSiteId!, mode: 'rate-limit' })}>Request Cloudflare rate limit</button>
          {waf.error && <p role="alert">{waf.error.message}</p>}
        </div>}
        {data.voiceTrunkId && data.incident.status !== 'Resolved' && canAudit &&
          <button className="btn" disabled={voice.isPending} onClick={() => voice.mutate(undefined)}>Request outbound restriction</button>}
        {voice.error && <p role="alert">{voice.error.message}</p>}
      </div>

      {/* Impact & Scope Highlights */}
      {(sourceIps.size > 0 || mailboxes.size > 0) && (
        <section className="panel" style={{ display: 'flex', gap: 24, padding: '12px 18px' }}>
          {mailboxes.size > 0 && (
            <div>
              <span className="cap" style={{ display: 'block', marginBottom: 4 }}>Affected Targets</span>
              <div style={{ display: 'flex', gap: 6 }}>
                {Array.from(mailboxes).map((m) => (
                  <span key={m} className="chip">{m}</span>
                ))}
              </div>
            </div>
          )}
          {sourceIps.size > 0 && (
            <div>
              <span className="cap" style={{ display: 'block', marginBottom: 4 }}>Source IPs</span>
              <div style={{ display: 'flex', gap: 6 }}>
                {Array.from(sourceIps).map((ip) => (
                  <span key={ip} className="chip mono">{ip}</span>
                ))}
              </div>
            </div>
          )}
        </section>
      )}

      {canAudit && <Link to={`/audit?incidentId=${encodeURIComponent(id)}`}>View incident audit log</Link>}
      {canAudit && data.findings.filter(f => f.ruleCode === 'web.malware' && f.evidence.path && f.evidence.sha256)
        .map(f => <div key={f.id}>
          <span className="mono">{f.evidence.path}</span>{' '}
          <button className="btn" disabled={siteFile.isPending}
            onClick={() => siteFile.mutate({ target: f.id, restore: false })}>Request file quarantine</button>
        </div>)}
      {siteFile.error && <p role="alert">{siteFile.error.message}</p>}
      <div className="row">
        {/* Timeline (Events, Findings, and Actions) */}
        <section className="panel" style={{ flex: 1.5, minWidth: 320 }}>
          <h2 style={{ marginBottom: 12 }}>Incident Timeline</h2>
          {data.findings.length === 0 && (!data.events || data.events.length === 0) && (
            <div className="cap">No events recorded.</div>
          )}
          <div style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
            {/* Merged chronological timeline items */}
            {(() => {
              type TimelineItem = {
                id: string
                ts: string
                badge: string
                badgeClass: string
                title: string
                detail: string
              }

              const items: TimelineItem[] = []

              data.findings.forEach((f) => {
                items.push({
                  id: `f-${f.id}`,
                  ts: f.firstSeen,
                  badge: 'Finding',
                  badgeClass: 'crit',
                  title: f.title,
                  detail: `${f.ruleCode} · ${Object.entries(f.evidence || {}).map(([k, v]) => `${k}=${v}`).join(', ')}`,
                })
              })

              data.actions.forEach((a) => {
                items.push({
                  id: `a-${a.id}`,
                  ts: a.executedAt ?? a.createdAt ?? data.incident.openedAt,
                  badge: a.mode === 'Auto' ? 'Auto Action' : 'Action',
                  badgeClass: a.status === 'Succeeded' ? 'ok' : a.status === 'PendingApproval' ? 'warn' : 'info',
                  title: `${a.label ?? a.kind} (${a.status})`,
                  detail: [a.params ? JSON.stringify(a.params) : '', data.actionResults?.[a.id]].filter(Boolean).join(' · '),
                })
              })

              data.events?.slice(0, 15).forEach((e) => {
                items.push({
                  id: `e-${e.id}`,
                  ts: e.ts,
                  badge: e.type,
                  badgeClass: '',
                  title: `${e.module}.${e.type}`,
                  detail: `${e.sourceIp ? `IP: ${e.sourceIp} ` : ''}${Object.entries(e.attrs || {}).map(([k, v]) => `${k}=${v}`).join(', ')}`,
                })
              })

              items.sort((a, b) => new Date(b.ts).getTime() - new Date(a.ts).getTime())

              return items.map((it) => (
                <div key={it.id} style={{ borderLeft: '2px solid var(--line)', paddingLeft: 12 }}>
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                    <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                      <span className={`pill ${it.badgeClass}`} style={{ fontSize: '0.75rem', padding: '2px 8px' }}>{it.badge}</span>
                      <b style={{ fontWeight: 500 }}>{it.title}</b>
                    </div>
                    <span className="cap">{timeAgo(it.ts)}</span>
                  </div>
                  {it.detail && (
                    <div className="cap" style={{ marginTop: 4, fontFamily: 'var(--mono)' }}>
                      {it.detail}
                    </div>
                  )}
                </div>
              ))
            })()}
          </div>
        </section>

        {/* What Kella did + Approval Actions */}
        <div style={{ flex: 1.2, minWidth: 300, display: 'flex', flexDirection: 'column', gap: 16 }}>
          <section className="panel">
            <h2 style={{ marginBottom: 12 }}>Waiting for your decision</h2>
            {approve.error && <div className="error">{approve.error.message}</div>}
            {reject.error && <div className="error">{reject.error.message}</div>}
            {pending.length === 0 && <div className="cap">Nothing to approve.</div>}
            {pending.map((a) => {
              const destructive = ['reset_mailbox_password', 'delete_held_messages', 'quarantine_site_file', 'restore_site_file'].includes(a.kind)
              return (
              <div key={a.id} style={{ display: 'flex', alignItems: 'center', gap: 12, padding: '10px 0', borderBottom: '1px solid var(--line)' }}>
                <div style={{ flex: 1 }}>
                  <div>{a.label ?? a.kind}</div>
                  {a.params && Object.keys(a.params).length > 0 && (
                    <div className="cap mono">{JSON.stringify(a.params)}</div>
                  )}
                </div>
                <button className="btn primary" onClick={() => {
                  if (!destructive || window.confirm(a.label ?? a.kind)) approve.mutate({ actionId: a.id, destructive })
                }} disabled={!(destructive || a.kind === 'enable_site_waf' ? canAudit : canRespond) || approve.isPending || reject.isPending}>Approve</button>
                <button className="btn" onClick={() => reject.mutate(a.id)} disabled={!canRespond || approve.isPending || reject.isPending}>Reject</button>
              </div>
              )
            })}
          </section>

          <section className="panel">
            <h2 style={{ marginBottom: 12 }}>Automated Actions</h2>
            {release.error && <div className="error">{release.error.message}</div>}
            {mailRemediation.error && <div className="error">{mailRemediation.error.message}</div>}
            {done.length === 0 && <div className="cap">No actions yet.</div>}
            <table>
              <tbody>
                {done.map((a) => (
                  <tr key={a.id}>
                    <td>
                      <div>{a.label ?? a.kind}</div>
                      {a.params && Object.keys(a.params).length > 0 && (
                        <div className="cap mono">{JSON.stringify(a.params)}</div>
                      )}
                    </td>
                    <td><span className={`pill ${a.status === 'Succeeded' ? 'ok' : a.status === 'Failed' ? 'crit' : ''}`}>{a.status}</span></td>
                    <td style={{ textAlign: 'right' }}>
                      {a.kind === 'hold_sender' && ['Queued', 'Sent', 'Succeeded'].includes(a.status) && (
                        <button className="btn" onClick={() => release.mutate({ id: a.id, kind: a.kind })} disabled={!canRespond || release.isPending}>
                          Release
                        </button>
                      )}
                      {a.kind === 'hold_sender' && a.status === 'Succeeded' && canAudit && <>
                        <button className="btn" disabled={mailRemediation.isPending}
                          onClick={() => mailRemediation.mutate({ actionId: a.id, kind: 'reset_mailbox_password' })}>Request password reset</button>
                        <button className="btn" disabled={mailRemediation.isPending} onClick={() => {
                          const queueId = window.prompt('Enter the exact held Postfix queue ID')?.trim()
                          if (queueId) mailRemediation.mutate({ actionId: a.id, kind: 'delete_held_messages', queueId })
                        }}>Request message purge</button>
                      </>}
                      {a.kind === 'block_ip' && a.status === 'Succeeded' && (
                        <button className="btn" onClick={() => release.mutate({ id: a.id, kind: a.kind })} disabled={!canRespond || release.isPending}>
                          Unblock IP
                        </button>
                      )}
                      {a.kind === 'cap_site_cpu' && a.status === 'Succeeded' && (
                        <button className="btn" onClick={() => release.mutate({ id: a.id, kind: a.kind })}
                          disabled={!canRespond || release.isPending}>Restore CPU quota</button>
                      )}
                      {a.kind === 'restrict_voice_trunk' && a.status === 'Succeeded' && canAudit &&
                        <button className="btn" disabled={voice.isPending} onClick={() => voice.mutate(a.id)}>Request trunk restore</button>}
                      {a.kind === 'quarantine_site_file' && a.status === 'Succeeded' && canAudit && (
                        <button className="btn" disabled={siteFile.isPending}
                          onClick={() => siteFile.mutate({ target: a.id, restore: true })}>Request file restore</button>
                      )}
                      {a.kind === 'enable_site_waf' && a.status === 'Succeeded' && canAudit && (
                        <button className="btn" onClick={() => release.mutate({ id: a.id, kind: a.kind })}
                          disabled={release.isPending}>Restore Cloudflare rule</button>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </section>
        </div>
      </div>
    </div>
  )
}
