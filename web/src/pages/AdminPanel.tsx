import { useQuery } from '@tanstack/react-query'
import { Link, Navigate } from 'react-router-dom'
import { api, canAdminister } from '../api'

const sections = [
  { to: '/settings/alerts', label: 'Alerts and action policies', description: 'Manage notification routes, on-call contacts and enforcement policies.' },
  { to: '/settings/ai', label: 'AI provider settings', description: 'Configure incident analysis for your organization.' },
  { to: '/settings/audit', label: 'Audit log', description: 'Review operator activity and event processing status.' },
]

export function AdminPanel() {
  const { data: user } = useQuery({ queryKey: ['me'], queryFn: api.me, staleTime: 30_000 })
  if (!user || !canAdminister(user)) {
    return <Navigate to="/panel" replace />
  }

  return <div className="page">
    <div>
      <h1>Admin panel</h1>
      <p className="sub">{user.organizationName}</p>
    </div>
    {sections.map(section => <section className="panel" key={section.to}>
      <div className="panel-head"><h2><Link to={section.to}>{section.label}</Link></h2></div>
      <p className="sub">{section.description}</p>
    </section>)}
  </div>
}
