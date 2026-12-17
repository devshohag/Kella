import { useMutation, useQuery } from '@tanstack/react-query'
import { useState } from 'react'
import { Link, Navigate } from 'react-router-dom'
import { api, canAdminister } from '../api'
import { visibleInEdition } from '../edition'

const sections = [
  { to: '/settings/alerts', label: 'Alerts and action policies', description: 'Manage notification routes, on-call contacts and enforcement policies.' },
  { to: '/settings/ai', label: 'AI provider settings', description: 'Configure incident analysis for your organization.' },
  { to: '/settings/audit', label: 'Audit log', description: 'Review operator activity and event processing status.' },
]

export function AdminPanel() {
  const { data: user } = useQuery({ queryKey: ['me'], queryFn: api.me, staleTime: 30_000 })
  const edition = useQuery({ queryKey: ['edition'], queryFn: api.edition, retry: false, staleTime: 300_000 })
  const visibleSections = sections.filter(s => visibleInEdition(s.to, edition.data?.edition))
  if (!user || !canAdminister(user)) {
    return <Navigate to="/panel" replace />
  }

  return <div className="page">
    <div>
      <h1>Admin panel</h1>
      <p className="sub">{user.organizationName}</p>
    </div>
    <SupportLookup />
    {visibleSections.map(section => <section className="panel" key={section.to}>
      <div className="panel-head"><h2><Link to={section.to}>{section.label}</Link></h2></div>
      <p className="sub">{section.description}</p>
    </section>)}
  </div>
}


// Operator support lookup by AppSumo license key (Lite step L8). The API
// only answers for emails in Kella:Support:Emails; everyone else gets 404.
function SupportLookup() {
  const [key, setKey] = useState('')
  const lookup = useMutation({ mutationFn: () => api.supportLicense(key.trim()) })
  return <section className="panel">
    <div className="panel-head"><h2>AppSumo license support</h2></div>
    <p className="sub">Look up a customer by license key: tier, status, organization and webhook history.</p>
    <form onSubmit={event => { event.preventDefault(); lookup.mutate() }}>
      <div className="row">
        <label>License key <input value={key} onChange={e => setKey(e.target.value)} required
          placeholder="xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx" /></label>
      </div>
      <button className="btn primary" disabled={lookup.isPending || !key.trim()}>Look up license</button>
    </form>
    {lookup.error && <p role="alert">{lookup.error.message}</p>}
    {lookup.data && <div>
      <p>Tier {lookup.data.tier} · {lookup.data.status}
        {lookup.data.organization ? ` · ${lookup.data.organization.name}` : ' · not attached yet'}</p>
      <table><thead><tr><th>Event</th><th>Received</th></tr></thead>
        <tbody>{lookup.data.events.map((event, i) => <tr key={i}>
          <td>{event.event}</td><td>{new Date(event.receivedAt).toLocaleString()}</td>
        </tr>)}</tbody></table>
    </div>}
  </section>
}
