import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useState } from 'react'
import { Link } from 'react-router-dom'
import { api, severityClass, timeAgo } from '../api'
import styles from './Management.module.css'
import { HourlyChart } from '../components/HourlyChart'

function VoicePrefixes({ id }: { id: string }) {
  const client = useQueryClient()
  const query = useQuery({ queryKey: ['voicePrefixes', id], queryFn: () => api.voicePrefixes(id) })
  const [allowed, setAllowed] = useState<string | null>(null)
  const [highRisk, setHighRisk] = useState<string | null>(null)
  const parse = (value: string) => value.split(/[\s,]+/).filter(Boolean)
  const save = useMutation({
    mutationFn: () => api.saveVoicePrefixes(id, parse(allowed ?? query.data?.allowed.join(', ') ?? ''),
      parse(highRisk ?? query.data?.highRisk.join(', ') ?? '')),
    onSuccess: async () => {
      await client.invalidateQueries({ queryKey: ['voicePrefixes', id] })
      setAllowed(null)
      setHighRisk(null)
    },
  })
  return <form onSubmit={event => { event.preventDefault(); save.mutate() }}>
    <label>Allowed prefixes <input disabled={!query.data} value={allowed ?? query.data?.allowed.join(', ') ?? ''}
      onChange={event => setAllowed(event.target.value)} placeholder="+880" /></label>
    <label>High-risk prefixes <input disabled={!query.data} value={highRisk ?? query.data?.highRisk.join(', ') ?? ''}
      onChange={event => setHighRisk(event.target.value)} /></label>
    <button className="btn" disabled={!query.data || save.isPending}>Save prefix policy</button>
    {(query.error ?? save.error) && <p role="alert">{(query.error ?? save.error)?.message}</p>}
  </form>
}
function ConfirmMailCampaign() {
  const workspaces = useQuery({ queryKey: ['workspaces'], queryFn: api.workspaces })
  const tenants = useQuery({ queryKey: ['tenants'], queryFn: api.tenants })
  const [workspace, setWorkspace] = useState('')
  const [tenant, setTenant] = useState('')
  const [sent, setSent] = useState('')
  const save = useMutation({
    mutationFn: () => api.confirmMailCampaign(workspace, tenant, new Date(sent).toISOString()),
  })
  return <section className="panel">
    <h2>Confirm a sent campaign</h2>
    <form onSubmit={event => { event.preventDefault(); save.mutate() }}>
      <label>Workspace <select required value={workspace} onChange={event => setWorkspace(event.target.value)}>
        <option value="">Select workspace</option>
        {workspaces.data?.map(item => <option key={item.id} value={item.id}>{item.name}</option>)}
      </select></label>
      <label>Customer <select required value={tenant} onChange={event => setTenant(event.target.value)}>
        <option value="">Select customer</option>
        {tenants.data?.map(item => <option key={item.id} value={item.id}>{item.name}</option>)}
      </select></label>
      <label>Local send time <input required type="datetime-local" value={sent} onChange={event => setSent(event.target.value)} /></label>
      <button className="btn" disabled={save.isPending || !workspace || !tenant || !sent}>Confirm campaign</button>
      {save.isSuccess && <span role="status">Campaign recorded.</span>}
      {(save.error ?? workspaces.error ?? tenants.error) && <p role="alert">{(save.error ?? workspaces.error ?? tenants.error)?.message}</p>}
    </form>
  </section>
}
function MailSendingIp({ id, address, canEdit }: { id: string; address?: string | null; canEdit: boolean }) {
  const client = useQueryClient()
  const [draft, setDraft] = useState<string | null>(null)
  const save = useMutation({
    mutationFn: (value: string | null) => api.setMailSendingIp(id, value),
    onSuccess: async () => {
      await client.invalidateQueries({ queryKey: ['guard', 'mail'] })
      setDraft(null)
    },
  })
  if (!canEdit) return <span className="mono">{address ?? 'Unconfirmed'}</span>
  return <form onSubmit={event => { event.preventDefault(); if (draft !== null) save.mutate(draft.trim() || null) }}>
    <input aria-label="Confirmed SMTP sending IP" maxLength={45} placeholder="Unconfirmed"
      value={draft ?? address ?? ''} disabled={save.isPending} onChange={event => setDraft(event.target.value)} />
    <button className="btn" disabled={draft === null || save.isPending}>Save</button>
    {save.error && <div role="alert">{save.error.message}</div>}
  </form>
}

export function Guard({ module }: { module: 'mail' | 'web' | 'voice' }) {
  const query = useQuery({ queryKey: ['guard', module], queryFn: () => api.guard(module), refetchInterval: 15_000 })
  const session = useQuery({ queryKey: ['me'], queryFn: api.me, enabled: module === 'mail' || module === 'voice' })
  const canEditMail = session.data?.role === 'Owner' || session.data?.role === 'Admin'
  const title = { mail: 'Mail Guard', web: 'Web Guard', voice: 'Voice Guard' }[module]
  const data = query.data
  return <div className="page"><div><h1>{title}</h1><p className="sub">Recent normalized events, affected customers and open incidents.</p></div>
    {module === 'mail' && <Link to="/mail/security" className="btn">Mail security and quarantine</Link>}
    {query.error && <p className="error">{query.error.message}</p>}{query.isPending && <p className="cap">Loading activity…</p>}
    {data && <>
      <section className={`panel ${styles.stats}`}><div><strong>{data.servers.length}</strong>Servers with detected services</div><div><strong>{data.assets.length}</strong>Mapped assets</div><div><strong>{data.incidents.length}</strong>Active incidents</div></section>
      {module === 'voice' && <>
        {!data.restricted && <section className="panel"><h2>PBX sources</h2>
          {!data.servers.length && <p className="empty">No reporting PBX servers.</p>}
          <table><thead><tr><th>Server</th><th>PBX</th><th>SIP security log</th><th>Call event log</th>
            <th>Event socket configuration</th><th>Trunk control</th></tr></thead>
            <tbody>{data.servers.map(server => <tr key={server.id}>
              <td>{server.name}</td><td>{server.voiceSetup?.detected.filter(name => ['asterisk', 'freeswitch', 'kamailio'].includes(name)).join(', ') || '—'}
                {server.voiceSetup?.version ? ` · ${server.voiceSetup.version}` : ''}</td>
              <td>{server.voiceSetup?.securityLog ?? 'Unverified'}</td><td>{server.voiceSetup?.callLog ?? 'Unverified'}</td>
              <td>{server.voiceSetup?.eventSocket ?? '—'}</td>
              <td>{server.voiceSetup?.trunkControl ?? 'Unverified'}</td>
            </tr>)}</tbody>
          </table>
        </section>}
        <section className={`panel ${styles.scroll}`}><h2>Trunk activity</h2>
          {!data.restricted && <Link to="/tenants">Map trunks to customers</Link>}
          {!data.voiceTrunks.length && <p className="empty">No mapped trunks.</p>}
          <table><thead><tr><th>Trunk</th><th>Customer</th><th>Observed starts</th><th>Observed ends</th><th>Starts without an observed end</th>
            <th>Peak concurrency from matched calls</th><th>Last call event</th><th>Recorded restriction</th></tr></thead>
            <tbody>{data.voiceTrunks.map(trunk => <tr key={trunk.id}>
              <td>{trunk.identifier}</td><td>{data.customers.find(customer => customer.id === trunk.tenantId)?.name ?? 'Unassigned'}</td>
              <td>{trunk.observedStarts}</td><td>{trunk.observedEnds}</td><td>{trunk.unmatchedStarts}</td><td>{trunk.peakMatchedConcurrency}</td>
              <td>{trunk.lastActivity ? timeAgo(trunk.lastActivity) : 'No observations'}</td>
              <td>{trunk.hasRecordedRestriction ? 'Active' : 'None recorded'}</td>
            </tr>)}</tbody>
          </table>
          {data.voiceTrunks.some(trunk => trunk.capped) && <p className="cap">Activity shows the latest 2,000 call events.</p>}
          {canEditMail && data.voiceTrunks.map(trunk => <details key={trunk.id}>
            <summary>Destination policy for {trunk.identifier}</summary><VoicePrefixes id={trunk.id} />
          </details>)}
        </section>
      </>}
      {module === 'web' && <section className={`panel ${styles.scroll}`}>
        <h2>Monitored sites</h2>
        {!data.restricted && <Link to="/tenants">Map sites to customers</Link>}
        {data.webSites.length === 0 ? <p className="empty">No site mappings available.</p> :
          <table><thead><tr><th>Site</th><th>Customer</th><th>Access log</th><th>Last minute sampled</th><th>ClamAV</th><th>Cloudflare</th></tr></thead>
            <tbody>{data.webSites.map(site => <tr key={site.id}>
              <td>{site.identifier}</td>
              <td>{data.customers.find(customer => customer.id === site.tenantId)?.name ?? 'Unassigned'}</td>
              <td>{site.source ? `${site.source.attrs.service} · ${site.source.attrs.status}` : 'Awaiting agent setup'}</td>
              <td>{site.traffic[0] ? `${site.traffic[0].attrs.rpm} requests · ${site.traffic[0].attrs.status5xx} server errors · ${timeAgo(site.traffic[0].ts)}` : 'No samples'}</td>
              <td>{site.scan ? `${site.scan.attrs.status} · ${timeAgo(site.scan.ts)}` : 'No scan result'}</td>
              <td>{site.wafModes.length ? site.wafModes.join(', ') : 'Unconfigured'}</td>
            </tr>)}</tbody>
          </table>}
      </section>}
      {module === 'mail' && !data.restricted && <section className={`panel ${styles.scroll}`}>
        <h2>Mail setup</h2>
        {data.servers.some(server => server.mailSetup?.logSource !== 'enabled') && <p role="alert">Mail collection needs attention. Detected mail services do not establish active protection. Check each server's mail source below; missing events do not mean that no attacks occurred.</p>}
        {data.assets.length === 0 && <p className="cap">No mailbox or domain ownership is mapped. Server-level events can still arrive, but customer attribution requires these mappings.</p>}
        <p className="cap">Configure a readable mail log and map mailboxes or domains to the correct server. Confirm the sending IP from the receiving SMTP server's connection log. Clear the field to remove the confirmation.</p>
        <div className="row"><Link to="/servers">Check agent sources</Link><Link to="/tenants">Manage asset ownership</Link>
        {canEditMail && <Link to="/settings/alerts">Manage protection rules</Link>}</div>
        {data.servers.length === 0 ? <p className="empty">No mail services detected yet.</p> :
          <table><thead><tr><th>Server</th><th>Detected</th><th>Postfix</th><th>Dovecot</th><th>Mail log</th><th>Login identity</th><th>Reported public IP</th><th>Configured SMTP bind</th><th>Admin-confirmed sending IP</th><th>Mapped assets</th></tr></thead>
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
                <td><MailSendingIp id={server.id} address={setup?.smtpSendingIp} canEdit={canEditMail} /></td>
                <td>{data.assets.filter(asset => asset.serverId === server.id).length}</td>
              </tr>
            })}</tbody>
          </table>}
      </section>}
      <section className="panel">
        <div className="panel-head"><h2>{module === 'web' ? 'Web events per hour' : module === 'mail' ? 'Mail logins per hour' : 'SIP logins per hour'}</h2><span className="cap">Last 24 h</span></div>
        <HourlyChart data={data.hourly} mode="grouped" label={`${module} activity per hour, oldest hour on the left`}
          colors={module === 'web' ? ['var(--chart-1)'] : ['var(--chart-fail)', 'var(--ok)']}
          empty={`No ${module} events received in the last 24 hours.`} />
      </section>
      <section className="panel"><h2>Active incidents</h2>{!data.incidents.length && <p className="empty">No active incidents.</p>}<table><tbody>{data.incidents.map(i => <tr key={i.id}><td><Link to={`/incidents/${i.id}`}>INC-{i.number}</Link></td><td>{i.title}</td><td><span className={`pill ${severityClass[i.severity]}`}>{i.severity}</span></td><td>{i.status}</td></tr>)}</tbody></table></section>
      {module === 'mail' && canEditMail && !data.restricted && <ConfirmMailCampaign />}
      {(module === 'mail' || module === 'voice') && data.pendingActions.length > 0 && <section className="panel">
        <h2>Pending approvals</h2>
        <table><thead><tr><th>Action</th><th>Requested</th></tr></thead><tbody>
          {data.pendingActions.map(action => <tr key={action.id}>
            <td><Link to={`/incidents/${action.incidentId}`}>{action.label}</Link></td><td>{timeAgo(action.createdAt)}</td>
          </tr>)}
        </tbody></table>
      </section>}
      {module === 'mail' && !data.restricted && <>
        <section className={`panel ${styles.scroll}`}>
          <h2>Postfix queue history</h2>
          {data.queueHistory.length === 0 ? <p className="empty">No queue samples received.</p> :
            <table><thead><tr><th>Server</th><th>Sampled</th><th>Active</th><th>Deferred</th></tr></thead><tbody>
              {data.queueHistory.map(sample => <tr key={sample.id}>
                <td>{data.servers.find(server => server.id === sample.serverId)?.name ?? sample.serverId}</td>
                <td>{timeAgo(sample.ts)}</td><td>{sample.attrs.active ?? '—'}</td><td>{sample.attrs.deferred ?? '—'}</td>
              </tr>)}
            </tbody></table>}
        </section>
        <section className="panel"><h2>Sending IP reputation</h2>
          {!data.reputation.length && <p className="empty">No reputation checks recorded yet.</p>}
          <table><thead><tr><th>Sending IP</th><th>Last verdict</th><th>Checked</th><th>Evidence</th></tr></thead><tbody>
            {data.reputation.map(r => <tr key={r.id}><td className="mono">{r.ip}</td>
              <td><span className={`pill ${r.listed ? 'crit' : 'ok'}`}>{r.listed ? 'Listed' : 'Not listed'}</span></td>
              <td>{timeAgo(r.lastChecked)}</td>
              <td>{r.incidentId ? <Link to={`/incidents/${r.incidentId}`}>{r.returnCode ?? 'View incident'}</Link> : '—'}</td>
            </tr>)}
          </tbody></table>
          {data.spamhausConfigured === false && <p className="empty">Spamhaus is not checked: set
            <span className="mono"> Kella__Mail__SpamhausDqsKey</span> to a Spamhaus Data Query Service key.
            Public Spamhaus mirrors are not queried.</p>}
          {!!data.reputationHistory?.length && <>
            <h3>Checks by source</h3>
            <table><thead><tr><th>Sending IP</th><th>Source</th><th>Result</th><th>Since</th><th>Last checked</th></tr></thead><tbody>
              {data.reputationHistory.map(c => <tr key={c.id}><td className="mono">{c.ip}</td><td className="mono">{c.source}</td>
                <td><span className={`pill ${reputationPill(c.status)}`}>{reputationLabel(c.status)}</span>
                  {c.returnCode && <span className="mono"> {c.returnCode}</span>}</td>
                <td>{timeAgo(c.firstSeenAt)}</td><td>{timeAgo(c.lastSeenAt)}</td>
              </tr>)}
            </tbody></table>
          </>}
        </section>
      </>}
      <section className={`panel ${styles.scroll}`}><h2>Recent events</h2>
        <table><thead><tr><th>When</th><th>Event</th><th>Source</th>{module === 'mail' && <th>Customer / asset</th>}<th>Details</th></tr></thead>
          <tbody>{data.events.map(e => <tr key={e.id}><td>{timeAgo(e.ts)}</td><td>{e.type}</td>
            <td className="mono">{e.sourceIp ?? '—'}</td>
            {module === 'mail' && <td>{[data.customers.find(c => c.id === e.tenantId)?.name,
              data.assets.find(a => a.id === e.assetId)?.identifier].filter(Boolean).join(' / ') || '—'}</td>}
            <td>{Object.entries(e.attrs).map(([k,v]) => `${k}: ${v}`).join(' · ')}</td></tr>)}</tbody>
        </table>
      </section>
    </>}
  </div>
}

function reputationLabel(status: string) {
  return ({ listed: 'Listed', 'not-listed': 'Not listed', refused: 'Query refused', error: 'Lookup failed',
    'not-configured': 'Not configured' } as Record<string, string>)[status] ?? status
}

function reputationPill(status: string) {
  return status === 'listed' ? 'crit' : status === 'not-listed' ? 'ok' : 'warn'
}
