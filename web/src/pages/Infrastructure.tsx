import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useState } from 'react'
import { Link } from 'react-router-dom'
import { api, timeAgo, type InfrastructureModule, type KellaAction } from '../api'

const titles = { database: 'Database Guard', container: 'Docker Guard', kubernetes: 'Kubernetes Guard' }

function actionOutput(action: KellaAction): string | undefined {
  if (!action.resultJson) return undefined
  try {
    const value = JSON.parse(action.resultJson) as { Output?: string; output?: string }
    return value.Output ?? value.output
  } catch {
    return undefined
  }
}

function observationSummary(attrs: Record<string, string>) {
  const format = (key: string, label: string) => attrs[key] === undefined ? undefined : `${label} ${attrs[key]}`
  const risks = [
    attrs.privileged === 'true' && 'Privileged', attrs.hostNetwork === 'true' && 'Host network',
    attrs.hostPid === 'true' && 'Host PID namespace', attrs.dockerSocket === 'true' && 'Docker socket',
    attrs.broadPorts === 'true' && 'Ports published on all interfaces',
  ]
  return [attrs.engine, attrs.state, attrs.health, attrs.status, attrs.image, attrs.node, attrs.owner, attrs.serviceType,
    format('authSource', 'Auth source'), format('tls', 'TLS'), format('connections', 'Connections'),
    format('exposure', 'Listener'), format('ports', 'Ports'), format('restarts', 'Restarts'),
    attrs.memoryBytes && `${Math.round(Number(attrs.memoryBytes) / 1048576)} MiB memory`,
    attrs.cpuPct && `${attrs.cpuPct}% CPU`,
    attrs.desired ? `${attrs.ready ?? '0'}/${attrs.desired} ready` : format('ready', 'Ready'),
    attrs.paused === 'true' && 'Rollout paused', ...risks, attrs.excluded === 'true' && 'Configuration findings excluded',
  ].filter(Boolean).join(' · ')
}

export function Infrastructure({ module }: { module: InfrastructureModule }) {
  const client = useQueryClient()
  const [selected, setSelected] = useState('')
  const { data: session } = useQuery({ queryKey: ['me'], queryFn: api.me })
  const admin = session?.role === 'Owner' || session?.role === 'Admin'
  const servers = useQuery({ queryKey: ['servers'], queryFn: api.servers })
  const targets = servers.data?.filter(s => (module === 'kubernetes') === (s.capabilities?.['platform.kubernetes'] === 'available')) ?? []
  const server = targets.find(s => s.id === selected) ?? targets[0]
  const queryKey = ['infrastructure', module, server?.id]
  const result = useQuery({ queryKey, queryFn: () => api.infrastructure(module, server!.id), enabled: !!server, refetchInterval: 10_000 })
  const change = useMutation({
    mutationFn: async ({ id, operation }: { id: string; operation: 'pause' | 'resume' | 'approve' }) => {
      if (operation === 'pause') return api.pauseInfrastructure(id)
      if (operation === 'resume') return api.resumeInfrastructure(id)
      await api.approveAction(id)
    },
    onSuccess: () => client.invalidateQueries({ queryKey }),
  })
  const data = result.data
  const executor = module === 'kubernetes' ? 'executor.rollout_control' : 'executor.container_control'
  return <div className="page">
    <h1>{titles[module]}</h1>
    {servers.error && <p role="alert">{servers.error.message}</p>}
    {servers.isPending && <p>Loading monitored sources…</p>}
    {!servers.isPending && !servers.error && !server && <p>No eligible sources enrolled.</p>}
    {server && <div className="panel-head">
      <label>{module === 'kubernetes' ? 'Cluster' : 'Server'} <select value={server.id} onChange={event => setSelected(event.target.value)}>
        {targets.map(target => <option key={target.id} value={target.id}>{target.name}</option>)}
      </select></label>
      <Link to={`/incidents?serverId=${encodeURIComponent(server.id)}`}>View incidents</Link>
    </div>}
    {server && result.isPending && <p>Loading activity…</p>}
    {result.error && <p role="alert">{result.error.message}</p>}
    {change.error && <p role="alert">{change.error.message}</p>}
    {data && <>
      {module === 'database' && <section className="panel">
        <h2>Database source setup</h2>
        <p>Detected services: {server?.detected.filter(name => ['postgresql', 'mysql', 'mariadb', 'redis'].includes(name)).join(', ') || 'None reported'}</p>
        {data.inventory.length === 0 && <p role="alert">No fresh database health has been received for this server. Detection alone does not enable database monitoring; this is not a clean bill of health.</p>}
        <p>PostgreSQL and MySQL monitoring requires an explicit source in the agent's databases configuration and a dedicated read-only connection. Redis health collection is not supported by this adapter.</p>
        <p className="cap">Database health is refreshed every minute and shown here for 15 minutes. Authentication failures require the supported PostgreSQL log or MySQL host-cache source. Mapping assets enables ownership attribution; it does not configure collection.</p>
        <div className="row"><Link to="/servers">Check reporting agent</Link><Link to="/tenants">Manage asset ownership</Link></div>
      </section>}
      <section className="panel">
        <div className="panel-head"><h2>Inventory</h2></div>
        {data.inventory.length === 0 && <p className="empty">No recent inventory has been reported.</p>}
        {data.inventory.length > 0 && <table>
          <thead><tr><th>Target</th><th>Observation</th><th>Last seen</th>{admin && module !== 'database' && <th>Response</th>}</tr></thead>
          <tbody>{data.inventory.map(item => {
            const attrs = item.attrs
            const target = attrs.workload ?? attrs.container ?? attrs.database
            const canPause = module === 'container' ? attrs.state === 'running' : attrs.kind === 'deployment' && attrs.paused === 'false'
            return <tr key={item.id}><td>{target}</td><td>{observationSummary(attrs)}</td><td>{timeAgo(item.ts)}</td>
              {admin && module !== 'database' && <td>{item.assetId && canPause && attrs.responseEnabled === 'true' && data.capabilities[executor] === 'available' &&
                <button className="btn" disabled={change.isPending} onClick={() => change.mutate({ id: item.assetId!, operation: 'pause' })}>
                  {module === 'container' ? 'Request container pause' : 'Request rollout pause'}
                </button>}</td>}
            </tr>
          })}</tbody>
        </table>}
      </section>
      <section className="panel">
        <div className="panel-head"><h2>Recent activity</h2></div>
        {data.activity.length === 0 && <p className="empty">No activity reported in the last 24 hours.</p>}
        {data.activity.length > 0 && <table>
          <thead><tr><th>Time</th><th>Event</th><th>Evidence</th></tr></thead>
          <tbody>{data.activity.map(event => <tr key={event.id}><td>{timeAgo(event.ts)}</td><td>{event.type.split('.')[1]?.replaceAll('_', ' ')}</td>
            <td>{Object.entries(event.attrs).filter(([key]) => key !== 'uid' && key !== 'cluster').map(([key, value]) =>
              <div key={key}><span className="cap">{key}</span> {value}</div>)}</td></tr>)}</tbody>
        </table>}
      </section>
      {module !== 'database' && <section className="panel">
        <div className="panel-head"><h2>Actions</h2></div>
        {data.actions.length === 0 && <p className="empty">No actions requested.</p>}
        {data.actions.length > 0 && <table>
          <thead><tr><th>Action</th><th>Status</th><th>Result</th>{admin && <th>Controls</th>}</tr></thead>
          <tbody>{data.actions.map(action => <tr key={action.id}><td>{action.label ?? action.kind}</td><td>{action.status}</td>
            <td>{actionOutput(action) ?? '—'}</td>{admin && <td>
              {action.status === 'PendingApproval' && <button className="btn" disabled={change.isPending}
                onClick={() => change.mutate({ id: action.id, operation: 'approve' })}>Approve action</button>}
              {action.kind.startsWith('pause_') && ['Succeeded', 'Failed'].includes(action.status) &&
                <button className="btn" disabled={change.isPending} onClick={() => change.mutate({ id: action.id, operation: 'resume' })}>Request resume</button>}
            </td>}</tr>)}</tbody>
        </table>}
      </section>}
    </>}
  </div>
}
