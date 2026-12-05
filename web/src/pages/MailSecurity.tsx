import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useState } from 'react'
import { Link } from 'react-router-dom'
import { api, canAdminister, timeAgo, type MailFilterRecord, type MailFilterPolicyInput } from '../api'
import styles from './MailSecurity.module.css'

const tabs = ['Overview', 'Messages', 'Quarantine', 'Filter settings'] as const

function Records({ records, onSelect }: { records: MailFilterRecord[]; onSelect: (id: string) => void }) {
  return <div className={styles.scroll}><table>
    <thead><tr><th>When</th><th>Subject / sender</th><th>Recipient</th><th>Score</th><th>Decision</th><th>State</th></tr></thead>
    <tbody>{records.map(record => <tr key={record.id}>
      <td>{timeAgo(record.ts)}</td>
      <td><button className={styles.detailLink} onClick={() => onSelect(record.id)}>{record.attrs.subject || record.attrs.messageId}</button>
        <div className="cap">{record.attrs.sender || 'Empty envelope sender'}</div></td>
      <td>{record.attrs.recipient}</td><td className="num">{record.attrs.score}</td>
      <td><span className={'pill ' + (!record.ambiguous && record.attrs.verdict === 'delivered' ? 'ok' : 'warn')}>{record.ambiguous ? 'Unresolved' : record.attrs.verdict}</span></td>
      <td>{record.ambiguous ? 'Review required' : record.attrs.state}</td>
    </tr>)}</tbody>
  </table>{records.length === 0 && <p className="empty">No matching mail observations.</p>}</div>
}

function Policy({ filter, onSave, pending }: {
  filter: MailFilterRecord; onSave: (input: MailFilterPolicyInput) => void; pending: boolean
}) {
  const [spam, setSpam] = useState(filter.attrs.spamThreshold ?? '')
  const [reject, setReject] = useState(filter.attrs.rejectThreshold ?? '')
  const supported = (filter.attrs.capabilities ?? '').split(',').includes('policy')
  return <form className={styles.policy} onSubmit={event => {
    event.preventDefault()
    onSave({ expectedVersion: filter.attrs.policyVersion, spamThreshold: Number(spam), rejectThreshold: Number(reject) })
  }}>
    <label>Spam threshold<input required type="number" min="0" max="99.99" step="any" value={spam} onChange={e => setSpam(e.target.value)} /></label>
    <label>Reject threshold<input required type="number" min={Number(spam) + 0.01} max="100" step="any" value={reject} onChange={e => setReject(e.target.value)} /></label>
    <button className="btn primary" disabled={!supported || pending}>Request policy change</button>
    {!supported && <p className="cap">This adapter has not enabled policy controls.</p>}
  </form>
}

export function MailSecurity() {
  const client = useQueryClient()
  const [tab, setTab] = useState<(typeof tabs)[number]>('Overview')
  const [customer, setCustomer] = useState('')
  const [days, setDays] = useState('1')
  const [verdict, setVerdict] = useState('')
  const [selected, setSelected] = useState<string | null>(null)
  const [offset, setOffset] = useState(0)
  const session = useQuery({ queryKey: ['me'], queryFn: api.me })
  const canEdit = canAdminister(session.data)
  const query = useQuery({
    queryKey: ['mailSecurity', customer, days, tab === 'Quarantine', offset, verdict],
    queryFn: () => api.mailSecurity(customer, tab === 'Quarantine' ? 30 : Number(days), offset, verdict, tab === 'Quarantine'),
    refetchInterval: 15_000,
  })
  const detail = useQuery({ queryKey: ['mailSecurityDetail', selected], queryFn: () => api.mailSecurityMessage(selected!), enabled: selected != null })
  const mutation = useMutation({
    mutationFn: async (operation: { kind: 'release' | 'policy' | 'approve' | 'reject'; id: string; policy?: MailFilterPolicyInput }) => {
      if (operation.kind === 'release') return api.mailSecurityRelease(operation.id)
      if (operation.kind === 'policy') return api.mailSecurityPolicy(operation.id, operation.policy!)
      if (operation.kind === 'reject') return api.rejectAction(operation.id)
      return api.approveAction(operation.id, true)
    },
    onSuccess: async () => {
      await client.invalidateQueries({ queryKey: ['mailSecurity'] })
      await client.invalidateQueries({ queryKey: ['mailSecurityDetail'] })
    },
  })
  const data = query.data
  const messages = data?.messages.filter(record => (!verdict || record.attrs.verdict === verdict) &&
    (tab !== 'Quarantine' || record.ambiguous || record.attrs.state === 'held')) ?? []
  const actions = selected ? detail.data?.actions ?? [] : data?.actions ?? []
  const record = detail.data?.message
  const reasons: { code: string; score: number; description: string }[] = record ? JSON.parse(record.attrs.reasons) : []
  const total = Object.values(data?.totals ?? {}).reduce((sum, value) => sum + value, 0)

  return <div className="page">
    <div><h1>Mail security</h1><p className="sub">Filter decisions, customer impact and approval-controlled response.</p></div>
    <div className={styles.tabs} role="tablist" aria-label="Mail security views">
      {tabs.map(value => <button key={value} role="tab" aria-selected={tab === value} className={tab === value ? styles.active : ''}
        onClick={() => { setTab(value); setOffset(0); setSelected(null); mutation.reset() }}>{value}</button>)}
      <Link to="/mail">Mail activity</Link>
    </div>
    <div className={'row ' + styles.toolbar}>
      <label>Customer<select value={customer} onChange={e => { setCustomer(e.target.value); setOffset(0); setSelected(null) }}>
        <option value="">All permitted customers</option>
        {data?.customers.map(item => <option key={item.id} value={item.id}>{item.name}</option>)}
      </select></label>
      <label>Period<select value={tab === 'Quarantine' ? '30' : days} disabled={tab === 'Quarantine'} onChange={e => { setDays(e.target.value); setOffset(0) }}>
        <option value="1">Last 24 hours</option><option value="7">Last 7 days</option><option value="30">Last 30 days</option>
      </select></label>
      <label>Decision<select value={verdict} onChange={e => { setVerdict(e.target.value); setOffset(0) }}>
        <option value="">All decisions</option>{['delivered', 'spam', 'quarantined', 'rejected'].map(value => <option key={value}>{value}</option>)}
      </select></label>
      <a className="btn" href={api.mailSecurityReportUrl(customer, tab === 'Quarantine' ? 30 : Number(days))}>Download CSV report</a>
    </div>
    {query.isPending && <p role="status">Loading mail security…</p>}
    {query.error && <p className="error" role="alert">{query.error.message}</p>}
    {mutation.error && <p className="error" role="alert">{mutation.error.message}</p>}
    {mutation.isSuccess && <p role="status">Request recorded. Check its action status below.</p>}
    {data?.truncated && <p role="alert">Observation limit reached. Select a shorter period. Totals describe the loaded observations.</p>}
    {!!data?.totals.unresolved && <p role="alert">Some observations have conflicting revisions at the same time. Their current state is unknown and controls are disabled until the filter reports an unambiguous update.</p>}
    {data && tab === 'Overview' && <>
      <div className={styles.stats}>
        {[['Observed messages', total], ['Delivered', data.totals.delivered ?? 0], ['Quarantined', data.totals.quarantined ?? 0],
          ['Rejected', data.totals.rejected ?? 0]].map(([label, value]) => <section className="panel" key={label}><span className="cap">{label}</span><strong className="num">{value}</strong></section>)}
      </div>
      <section className="panel"><h2>Detection categories</h2><div className="row">{Object.entries(data.categories).map(([label, value]) =>
        <p key={label}>{label} <strong>{value}</strong></p>)}</div></section>
      <section className="panel"><h2>Observations by hour</h2>
        {data.hourly.length ? <div className={styles.chart}>{data.hourly.map(hour => <div key={hour.at} title={new Date(hour.at).toLocaleString() + ': ' + hour.count}>
          <span style={{ height: Math.max(4, hour.count / Math.max(...data.hourly.map(h => h.count)) * 100) + 'px' }} />
          <small>{new Date(hour.at).getUTCHours()}:00</small></div>)}</div> : <p className="empty">No observations in this period.</p>}
        <p className="cap">Hourly counts use UTC. Each observation is one message and recipient.</p>
      </section>
    </>}
    {data && tab !== 'Filter settings' && <section className="panel">
      <h2>{tab === 'Quarantine' ? 'Held messages' : 'Message decisions'}</h2>
      <p className="cap">Showing up to 100 records from position {offset + 1}.</p>
      <Records records={messages} onSelect={setSelected} />
      <div className="row">
        <button className="btn" disabled={offset === 0} onClick={() => setOffset(Math.max(0, offset - 100))}>Previous</button>
        <button className="btn" disabled={!data.hasMore} onClick={() => setOffset(offset + 100)}>Next</button>
      </div>
    </section>}
    {selected && <section className="panel">
      <div className="panel-head"><h2>Message decision</h2><button className="btn" onClick={() => setSelected(null)}>Close detail</button></div>
      {detail.isPending && <p role="status">Loading message detail…</p>}
      {detail.error && <p className="error">{detail.error.message}</p>}
      {record && <>
        <h3>{record.attrs.subject || record.attrs.messageId}</h3>
        <p>From {record.attrs.sender || 'empty envelope sender'} to {record.attrs.recipient}</p>
        <p>Score <strong className="num">{record.attrs.score}</strong> · {record.attrs.verdict} · {record.ambiguous ? 'Review required' : record.attrs.state}</p>
        {record.ambiguous && <p role="alert">Conflicting observations share this timestamp. Release is disabled; verify the filter's current state.</p>}
        <div className={styles.scroll}><table><thead><tr><th>Signal</th><th>Score</th><th>Explanation</th></tr></thead>
          <tbody>{reasons.map((reason, index) => <tr key={reason.code + '-' + index}><td>{reason.code}</td><td>{reason.score}</td><td>{reason.description}</td></tr>)}</tbody></table></div>
        {canEdit && !record.ambiguous && record.attrs.state === 'held' && <button className="btn primary" disabled={mutation.isPending}
          onClick={() => mutation.mutate({ kind: 'release', id: record.id })}>Request release</button>}
      </>}
    </section>}
    {data && tab === 'Filter settings' && <section className="panel"><h2>Connected filters</h2>
      <p className="cap">Controls require local agent permission and a fresh, available adapter.</p>
      {data.filters.length === 0 && <p className="empty">No filter status is visible. Configure the agent adapter on a mail server.</p>}
      {data.filters.map(filter => <section className={styles.filter} key={filter.id}>
        <div className="panel-head"><h3>{filter.attrs.adapter}</h3><span className={'pill ' + (filter.stale || filter.ambiguous ? 'warn' : filter.attrs.status === 'available' ? 'ok' : 'crit')}>
          {filter.ambiguous ? 'Review required' : filter.stale ? 'stale' : filter.attrs.status}</span></div>
        <p className="cap">Server {filter.serverId} · reported {timeAgo(filter.ts)}</p>
        <p>Capabilities {filter.attrs.capabilities || 'unavailable'}</p>
        {canEdit && !filter.ambiguous && !filter.stale && filter.attrs.status === 'available' && <Policy key={filter.serverId + '-' + filter.attrs.adapter + '-' + filter.attrs.policyVersion} filter={filter} pending={mutation.isPending}
          onSave={policy => mutation.mutate({ kind: 'policy', id: filter.id, policy })} />}
      </section>)}
    </section>}
    <section className="panel"><h2>Action requests</h2>
      <p className="cap">Delivery is confirmed by the mail system. A requested release has not yet delivered the message.</p>
      <div className={styles.scroll}><table><thead><tr><th>Action</th><th>Requested</th><th>Status</th>{canEdit && <th>Decision</th>}</tr></thead>
        <tbody>{actions.map(action => <tr key={action.id}><td>{action.label ?? action.kind}</td><td>{action.createdAt && timeAgo(action.createdAt)}</td>
          <td>{action.status}</td>{canEdit && <td>{action.status === 'PendingApproval' && <div className="row">
            <button className="btn" disabled={mutation.isPending} onClick={() => {
              if (window.confirm('Approve this mail filter operation? Releasing mail can deliver a harmful message.')) mutation.mutate({ kind: 'approve', id: action.id })
            }}>Approve</button>
            <button className="btn" disabled={mutation.isPending} onClick={() => mutation.mutate({ kind: 'reject', id: action.id })}>Reject</button>
          </div>}</td>}</tr>)}</tbody></table></div>
      {actions.length === 0 && <p className="empty">No action requests.</p>}
    </section>
  </div>
}
