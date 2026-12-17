import { useMutation, useQuery } from '@tanstack/react-query'
import { useState } from 'react'
import { Link } from 'react-router-dom'
import { api, type ReportRange } from '../api'
import { ReportSummaries } from './ReportSummaries'
import { reportScopesForEdition } from '../edition'

const idPattern = '[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}'

function initialDates() {
  const now = new Date()
  return { start: new Date(now.getTime() - 6 * 86_400_000).toISOString().slice(0, 10), end: now.toISOString().slice(0, 10) }
}

export function Reports() {
  const session = useQuery({ queryKey: ['me'], queryFn: api.me })
  const edition = useQuery({ queryKey: ['edition'], queryFn: api.edition, retry: false, staleTime: 300_000 })
  const scopes = reportScopesForEdition(edition.data?.edition)
  const canConfigure = !session.data?.restricted && ['Owner', 'Admin'].includes(session.data?.role ?? '')
  const [dates, setDates] = useState(initialDates)
  const [kind, setKind] = useState('organization')
  const [targetId, setTargetId] = useState('')
  const [range, setRange] = useState<ReportRange | null>(null)
  const report = useQuery({ queryKey: ['operationalReport', range], queryFn: () => api.operationalReport(range!), enabled: range != null })
  const download = useMutation({
    mutationFn: (format: 'csv' | 'html' | 'pdf') => api.reportExportLink(range!, format),
    onSuccess: file => window.location.assign(file.url),
  })
  const data = report.data

  return <div className="page"><h1>Operational reports</h1>
    <form className="panel row" onSubmit={event => {
      event.preventDefault()
      const end = new Date(dates.end + 'T00:00:00Z')
      end.setUTCDate(end.getUTCDate() + 1)
      setRange({ from: new Date(dates.start + 'T00:00:00Z').toISOString(), to: end.toISOString(), kind,
        targetId: kind === 'organization' ? null : targetId.trim() })
    }}>
      <label>From (UTC)<input required type="date" value={dates.start} max={dates.end}
        onChange={e => setDates({ ...dates, start: e.target.value })} /></label>
      <label>Through (UTC)<input required type="date" value={dates.end} min={dates.start}
        onChange={e => setDates({ ...dates, end: e.target.value })} /></label>
      <label>Scope<select value={kind} onChange={e => { setKind(e.target.value); setTargetId('') }}>
        {scopes.map(scope => <option key={scope} value={scope}>{scope}</option>)}
      </select></label>
      {kind !== 'organization' && <label>{kind === 'cluster' ? 'Cluster reporting server ID' : 'Target ID'}
        <input required pattern={idPattern} value={targetId} onChange={e => setTargetId(e.target.value)} />
      </label>}
      <button className="btn primary" disabled={report.isFetching}>Run report</button>
    </form>
    {report.isFetching && <p role="status">Loading report…</p>}
    {report.error && <p role="alert">{report.error.message}</p>}
    {data && <section className="panel">
      <div className="panel-head"><h2>Observed records</h2><div className="row">
        {(['csv', 'html', 'pdf'] as const).map(format => <button type="button" className="btn" key={format}
          disabled={download.isPending} onClick={() => download.mutate(format)}>Download {format.toUpperCase()}</button>)}
      </div></div>
      {download.error && <p role="alert">{download.error.message}</p>}
      {data.truncated && <p role="status">Result limit reached. Select a shorter date range for more records.</p>}
      {!data.incidents.length && !data.findings.length && !data.actions.length && !data.health.length &&
        <p>No records in the selected range.</p>}
      {!!data.incidents.length && <table><caption>Incidents</caption>
        <thead><tr><th>Incident</th><th>Type</th><th>Status</th><th>Ack time (s)</th><th>Containment (s)</th></tr></thead>
        <tbody>{data.incidents.map(i => <tr key={i.id}><td><Link to={`/incidents/${i.id}`}>INC-{i.number}</Link></td>
          <td>{i.type}</td><td>{i.status}</td><td>{i.acknowledgementSeconds?.toFixed(0) ?? '—'}</td>
          <td>{i.containmentSeconds?.toFixed(0) ?? '—'}</td></tr>)}</tbody>
      </table>}
      {!!data.findings.length && <details><summary>Findings ({data.findings.length})</summary><ul>
        {data.findings.map(row => <li key={row.id}>{row.rule} · {row.severity} · {new Date(row.at).toLocaleString()} · {row.id}</li>)}
      </ul></details>}
      {!!data.actions.length && <details><summary>Action outcomes ({data.actions.length})</summary><ul>
        {data.actions.map(row => <li key={row.id}>{row.kind} · {row.outcome} · {row.id}</li>)}
      </ul></details>}
      {!!data.health.length && <details><summary>Health observations ({data.health.length})</summary><ul>
        {data.health.map(row => <li key={`${row.serverId}:${row.at}:${row.eventType}`}>
          {row.eventType} · {row.severity} · {new Date(row.at).toLocaleString()} · {row.serverId}
        </li>)}
      </ul></details>}
    </section>}
    {!!data?.aiAnalyses.length && <section className="panel"><h2>AI-generated explanations</h2>
      {data.aiAnalyses.map(row => <article key={row.incidentId}><Link to={`/incidents/${row.incidentId}`}>Incident details</Link>
        <p>{row.explanation.whatHappened}</p></article>)}
    </section>}
    {canConfigure && <ReportSummaries />}
  </div>
}
