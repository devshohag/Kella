import { useMemo, useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Link, useSearchParams } from 'react-router-dom'
import { api, timeAgo, type BlastRadius, type GraphEdge, type GraphNode, type GraphStatus } from '../api'
import { label, layout, merge, riskLevel, summarize, typeOrder, visible, type Filters } from '../graph/layout'
import styles from './RiskMap.module.css'

const WIDTH = 900
const HEIGHT = 620
const searchable = ['Mailbox', 'Server', 'Tenant', 'Domain', 'IpAddress', 'Site', 'SipTrunk', 'Container', 'CloudInstance']

export function RiskMap() {
  const qc = useQueryClient()
  const [params, setParams] = useSearchParams()
  const session = useQuery({ queryKey: ['me'], queryFn: api.me })
  const isAdmin = session.data?.role === 'Owner' || session.data?.role === 'Admin'
  const restricted = session.data?.restricted ?? true
  const status = useQuery({ queryKey: ['graph-status'], queryFn: api.graphStatus, enabled: !restricted })
  const toggle = useMutation({
    mutationFn: api.setGraph,
    onSuccess: () => qc.invalidateQueries({ queryKey: ['graph-status'] }),
  })
  const enabled = restricted || status.data?.enabled

  if (!restricted && status.data && !status.data.enabled)
    return (
      <div className="page">
        <h1>Risk Map</h1>
        <section className="panel">
          <p>The Risk Map shows how servers, sending IPs, mailboxes and customers connect, so one compromise
            can be traced to every customer it affects. It is off for this organization.</p>
          {isAdmin
            ? <button className="btn primary" disabled={toggle.isPending} onClick={() => toggle.mutate(true)}>Enable Risk Map</button>
            : <p className="cap">An Owner or Admin can enable it.</p>}
          {toggle.error && <p className="cap">{toggle.error.message}</p>}
        </section>
      </div>
    )
  if (!enabled) return <div className="page"><h1>Risk Map</h1><p className="cap">Loading…</p></div>
  return <RiskMapView key={params.get('node') ?? 'empty'} focus={params.get('node')} highlight={params.get('highlight')?.split(',') ?? []} restricted={restricted}
    isAdmin={isAdmin} onFocus={id => setParams({ node: id })} statusLine={status.data} />
}

function RiskMapView({ focus, highlight, restricted, isAdmin, onFocus, statusLine }: {
  focus: string | null; highlight: string[]; restricted: boolean; isAdmin: boolean; onFocus: (id: string) => void
  statusLine?: GraphStatus
}) {
  const qc = useQueryClient()
  const [type, setType] = useState('Mailbox')
  const [search, setSearch] = useState('')
  const [extra, setExtra] = useState<{ nodes: GraphNode[]; edges: GraphEdge[] }>({ nodes: [], edges: [] })
  const [selected, setSelected] = useState<string | null>(null)
  const [hovered, setHovered] = useState<string | null>(null)
  const [groupPage, setGroupPage] = useState(0)
  const [groupSearch, setGroupSearch] = useState('')
  const [edgeLimit, setEdgeLimit] = useState(50)
  const [blast, setBlast] = useState<BlastRadius | null>(null)
  const [filters, setFilters] = useState<Filters>({ types: new Set(), minRisk: 0, attackedWithinDays: null })
  const results = useQuery({ queryKey: ['graph-search', type, search], queryFn: () => api.graphNodes(type, search) })
  const neighborhood = useQuery({ queryKey: ['graph-neighborhood', focus], queryFn: () => api.graphNeighborhood(focus!, 2),
    enabled: !!focus })
  const risk = useQuery({ queryKey: ['graph-risk'], queryFn: api.graphRisk })
  const exposure = useQuery({ queryKey: ['graph-exposure'], queryFn: api.graphExposure })
  const campaigns = useQuery({ queryKey: ['graph-campaigns'], queryFn: api.graphCampaigns, enabled: !restricted })
  const vulnerabilities = useQuery({ queryKey: ['graph-vulns'], queryFn: api.graphVulnerabilities, enabled: !restricted })
  const acknowledge = useMutation({ mutationFn: api.acknowledgeVulnerability,
    onSuccess: () => qc.invalidateQueries({ queryKey: ['graph-vulns'] }) })
  const refresh = useMutation({ mutationFn: api.refreshGraph, onSuccess: () => qc.invalidateQueries() })
  const blastRadius = useMutation({ mutationFn: api.blastRadius, onSuccess: setBlast })
  const expand = useMutation({
    mutationFn: (id: string) => api.graphNeighborhood(id, 1),
    onSuccess: data => setExtra(current => ({
      nodes: merge(current.nodes, data.nodes.map(n => n.node)), edges: merge(current.edges, data.edges),
    })),
  })

  const riskById = useMemo(() => new Map((risk.data?.items ?? []).map(r => [r.nodeId, r.score])), [risk.data])
  const allNodes = useMemo(() => merge(neighborhood.data?.nodes.map(n => n.node) ?? [], extra.nodes), [neighborhood.data, extra.nodes])
  const allEdges = useMemo(() => merge(neighborhood.data?.edges ?? [], extra.edges), [neighborhood.data, extra.edges])
  const shown = useMemo(() => focus ? visible(focus, allNodes, allEdges, filters, riskById, neighborhood.dataUpdatedAt) : { nodes: [], edges: [] },
    [focus, allNodes, allEdges, filters, riskById, neighborhood.dataUpdatedAt])
  const drawing = useMemo(() => summarize(focus ?? '', shown.nodes, shown.edges, [...(selected ? [selected] : []), ...highlight.slice(0, 10)]), [focus, shown, selected, highlight])
  const placed = useMemo(() => focus ? layout(focus, drawing.nodes, drawing.edges, WIDTH, HEIGHT) : [], [focus, drawing])
  const position = new Map(placed.map(p => [p.node.id, p]))
  const affected = new Set([...(blast?.tenants ?? []), ...(blast?.assets ?? [])].map(i => i.nodeId))
  const marked = new Set(highlight)
  const selectedNode = allNodes.find(n => n.id === selected)
  const selectedGroup = drawing.groups.get(selected ?? '')
  const groupMembers = selectedGroup?.members.filter(node => label(node).toLowerCase().includes(groupSearch.toLowerCase())) ?? []
  const selectedEdges = allEdges.filter(e => e.from === selected || e.to === selected)
  const nodeName = (id: string) => { const n = allNodes.find(x => x.id === id); return n ? label(n) : id.slice(0, 8) }

  return (
    <div className="page">
      <div className="panel-head">
        <div>
          <h1>Risk Map</h1>
          {statusLine && <p className="cap">{statusLine.nodes} nodes, {statusLine.edges} relationships · reconciled {timeAgo(statusLine.reconciledAt)}
            {statusLine.sources?.aws && <> · AWS {statusLine.sources.aws.stale
              ? <span className="pill warn">stale since {timeAgo(statusLine.sources.aws.lastSuccessAt)} ({statusLine.sources.aws.state})</span>
              : <>collected {timeAgo(statusLine.sources.aws.lastSuccessAt)}</>}</>}
            {statusLine.limitReached && <span className="pill warn"> {statusLine.limitReached}</span>}</p>}
        </div>
        {isAdmin && <button className="btn" disabled={refresh.isPending} onClick={() => refresh.mutate()}>Refresh analysis</button>}
      </div>

      <section className={`panel ${styles.toolbar}`}>
        <select aria-label="Node type" value={type} onChange={e => setType(e.target.value)}>
          {searchable.map(t => <option key={t}>{t}</option>)}
        </select>
        <input aria-label="Search" placeholder="Search tenant, domain, mailbox, IP or server" value={search}
          onChange={e => setSearch(e.target.value)} />
        <div className={styles.results}>
          {(results.data ?? []).slice(0, 12).map(n => (
            <button key={n.id} className="chip" onClick={() => { setExtra({ nodes: [], edges: [] }); setBlast(null); onFocus(n.id) }}>
              {label(n)}</button>))}
          {results.data?.length === 0 && <span className="cap">No matches in your scope.</span>}
        </div>
      </section>

      <div className={styles.layout}>
        <section className="panel">
          <div className={styles.filters}>
            <label>Show
              <select aria-label="Type filter" value={[...filters.types][0] ?? ''}
                onChange={e => setFilters(f => ({ ...f, types: e.target.value ? new Set([e.target.value]) : new Set() }))}>
                <option value="">All types</option>
                {typeOrder.map(t => <option key={t}>{t}</option>)}
              </select>
            </label>
            <label>Risk
              <select aria-label="Risk filter" value={filters.minRisk} onChange={e => setFilters(f => ({ ...f, minRisk: Number(e.target.value) }))}>
                <option value={0}>Any</option><option value={40}>Medium and above</option><option value={70}>High</option>
              </select>
            </label>
            <label>Attacked
              <select aria-label="Attack recency" value={filters.attackedWithinDays ?? ''}
                onChange={e => setFilters(f => ({ ...f, attackedWithinDays: e.target.value ? Number(e.target.value) : null }))}>
                <option value="">Any time</option><option value={1}>Last 24 hours</option><option value={7}>Last 7 days</option>
              </select>
            </label>
            {focus && <button className="btn" disabled={blastRadius.isPending} onClick={() => blastRadius.mutate(focus)}>Blast radius</button>}
            {blast && <button className="btn" onClick={() => setBlast(null)}>Clear</button>}
          </div>
          {!focus && <p className="empty">Search for a mailbox, server, customer or IP to open its part of the map.</p>}
          {neighborhood.error && <p className="cap">{neighborhood.error.message}</p>}
          {neighborhood.data?.truncated && <p className="cap">Large neighborhood: showing the first part. Expand nodes to load more.</p>}
          {drawing.groups.size > 0 && <p className="cap" role="status">{shown.nodes.length} loaded nodes · {drawing.nodes.length} drawn nodes and groups. Select a group to search all its members.</p>}
          {focus && <svg className={styles.map} viewBox={`0 0 ${WIDTH} ${HEIGHT}`} role="img" aria-label="Risk Map">
            {drawing.edges.map(e => {
              const a = position.get(e.from), b = position.get(e.to)
              if (!a || !b) return null
              const attack = e.type === 'attacked_by'
              return <line key={e.id} x1={a.x} y1={a.y} x2={b.x} y2={b.y}
                className={`${styles.edge} ${attack ? styles.attack : ''} ${marked.has(e.id) ? styles.marked : ''} ${selected && e.from !== selected && e.to !== selected ? styles.dim : ''}`}>
                <title>{e.type}{e.count > 1 ? ` × ${e.count}` : ''}</title></line>
            })}
            {placed.map(({ node, x, y }) => {
              const score = riskById.get(node.id)
              const classes = [styles.node, styles[node.type] ?? '', node.id === focus ? styles.focus : '',
                affected.has(node.id) ? styles.affected : '', marked.has(node.id) ? styles.marked : '',
                node.id === selected ? styles.selected : ''].join(' ')
              return <g key={node.id} transform={`translate(${x},${y})`} className={classes}
                role="button" tabIndex={0} aria-label={`${node.type}: ${label(node)}`}
                onMouseEnter={() => setHovered(node.id)} onMouseLeave={() => setHovered(null)}
                onFocus={() => setHovered(node.id)} onBlur={() => setHovered(null)}
                onKeyDown={event => { if (event.key === 'Enter' || event.key === ' ') { event.preventDefault(); setSelected(node.id); setGroupPage(0); setGroupSearch('') } }}
                onClick={() => { setSelected(node.id); setGroupPage(0); setGroupSearch('') }}
                onDoubleClick={() => { if (node.type !== 'Summary') expand.mutate(node.id) }}>
                <circle r={node.id === focus ? 14 : node.type === 'Summary' ? 18 : 9} />
                {(node.id === focus || node.id === selected || node.id === hovered || node.type === 'Summary' ||
                  !['AttackerIp', 'IpAddress'].includes(node.type) && placed.length <= 20) &&
                  <text y={node.type === 'Summary' ? -25 : -19} textAnchor="middle">{label(node).slice(0, 36)}</text>}
                {node.type === 'Summary' && <text textAnchor="middle" y={4}>{drawing.groups.get(node.id)?.members.length}</text>}
                {score !== undefined && (node.type === 'Tenant' || node.type === 'Server') &&
                  <text y={24} textAnchor="middle" className={styles.score}>{score}</text>}
                <title>{node.type}: {label(node)}</title>
              </g>
            })}
          </svg>}
          <p className="cap">Click a node for details, double-click to load its neighbors. Red: customers and assets in the blast radius.</p>
        </section>

        <aside className={styles.side}>
          {selectedGroup && <section className="panel">
            <h2>{label(selectedGroup.node)}</h2>
            <p className="cap">These are grouped for readability. Select a member to inspect its actual relationships.</p>
            <label>Find a member<input value={groupSearch} onChange={event => { setGroupSearch(event.target.value); setGroupPage(0) }} /></label>
            <ul className={styles.list}>{groupMembers.slice(groupPage * 25, groupPage * 25 + 25).map(node =>
              <li key={node.id}><button className="link" onClick={() => setSelected(node.id)}>{label(node)}</button>
                <button className="btn" onClick={() => onFocus(node.id)}>Open map</button></li>)}</ul>
            <p className="cap">{groupMembers.length} matching members · page {groupPage + 1}</p>
            <button className="btn" disabled={groupPage === 0} onClick={() => setGroupPage(groupPage - 1)}>Previous members</button>
            <button className="btn" disabled={(groupPage + 1) * 25 >= groupMembers.length} onClick={() => setGroupPage(groupPage + 1)}>Next members</button>
          </section>}
          {blast && <section className="panel">
            <h2>Blast radius of {nodeName(blast.startId)}</h2>
            {blast.sharedSendingIps.map(s => <p key={s.nodeId}>Sending IP <span className="mono">{s.ip}</span> serves
              <strong> {s.tenants}</strong> customers{s.otherTenants.length > 0 && <>: {s.otherTenants.join(', ')}</>}</p>)}
            <p className="cap">{blast.tenants.length} customers and {blast.assets.length} assets within {blast.depth} steps
              {blast.truncated && ' (limited)'}</p>
            <ul className={styles.list}>
              {blast.tenants.map(t => <li key={t.nodeId}><strong>{t.name ?? t.key}</strong>
                <span className="cap"> via {t.path.map(p => p.edge).join(' → ')}</span></li>)}
            </ul>
          </section>}
          {selectedNode && <section className="panel">
            <h2>{label(selectedNode)}</h2>
            <p className="cap">{selectedNode.type} · first seen {timeAgo(selectedNode.firstSeen)} · last seen {timeAgo(selectedNode.lastSeen)}</p>
            {riskById.has(selectedNode.id) && <p>Risk score <span className={`pill ${riskLevel(riskById.get(selectedNode.id)!) === 'high' ? 'crit'
              : riskLevel(riskById.get(selectedNode.id)!) === 'medium' ? 'warn' : 'ok'}`}>{riskById.get(selectedNode.id)}</span></p>}
            <ul className={styles.list}>
              {selectedEdges.slice(0, edgeLimit).map(e => <li key={e.id}>{e.from === selectedNode.id ? '' : `${nodeName(e.from)} `}<span className="mono">{e.type}</span>
                {e.from === selectedNode.id ? ` ${nodeName(e.to)}` : ''}{e.count > 1 && <span className="cap"> × {e.count}, last {timeAgo(e.lastSeen)}</span>}</li>)}
            </ul>
            {selectedEdges.length > edgeLimit && <button className="btn" onClick={() => setEdgeLimit(edgeLimit + 50)}>Show 50 more relationships</button>}
            <Evidence node={selectedNode} isAdmin={isAdmin} restricted={restricted} />
          </section>}
          <section className="panel">
            <h2>Top risk</h2>
            <p className="cap">Computed {timeAgo(risk.data?.computedAt ?? null)}</p>
            <table><tbody>
              {(risk.data?.items ?? []).slice(0, 8).map(r => <tr key={r.nodeId}>
                <td><button className="link" onClick={() => onFocus(r.nodeId)}>{r.name}</button> <span className="cap">{r.type}</span></td>
                <td><span className={`pill ${riskLevel(r.score) === 'high' ? 'crit' : riskLevel(r.score) === 'medium' ? 'warn' : 'ok'}`}>{r.score}</span></td>
              </tr>)}
            </tbody></table>
          </section>
          <section className="panel">
            <h2>Internet exposure</h2>
            <p className="cap">Computed {timeAgo(exposure.data?.computedAt ?? null)}. Listening ports are not collected, so exposure is unverified.</p>
            <ul className={styles.list}>
              {(exposure.data?.items ?? []).map(r => <li key={r.serverNodeId}>
                <button className="link" onClick={() => onFocus(r.serverNodeId)}>{r.server}</button>
                <span className="mono"> {r.publicIps.join(', ') || 'no public IP known'}</span>
                <div className="cap">{r.services.map(s => `${s.name}${s.version ? ` ${s.version}` : ''} (${s.exposure === 'unknown' ? 'unknown' : s.ports})`).join(' · ')}</div>
              </li>)}
            </ul>
          </section>
          {!restricted && <section className="panel">
            <h2>Vulnerabilities to fix first</h2>
            <p className="cap">Ranked by severity × internet reachability × customers on the host. Computed {timeAgo(vulnerabilities.data?.computedAt ?? null)}</p>
            {(vulnerabilities.data?.items ?? []).length === 0 && <p className="empty">No open scanner findings.</p>}
            <ul className={styles.list}>
              {(vulnerabilities.data?.items ?? []).slice(0, 6).map(v => <li key={v.edgeId}>
                <span className={`pill ${v.severity === 'critical' ? 'crit' : v.severity === 'high' ? 'warn' : ''}`}>{v.severity}</span>{' '}
                <strong>{v.advisory}</strong> {v.package} {v.installed}{v.fixed && ` → ${v.fixed}`}
                <div className="cap">{v.container} on {v.server} · {v.reachability} · {v.customers} customers · score {v.score}
                  {v.scannerStatus && v.scannerStatus !== 'available' && ` · scanner ${v.scannerStatus}`}</div>
                {v.state === 'open' && !restricted && <button className="link" disabled={acknowledge.isPending}
                  onClick={() => acknowledge.mutate(v.edgeId)}>Acknowledge</button>}
                {v.state !== 'open' && <span className="cap">{v.state}</span>}
              </li>)}
            </ul>
          </section>}
          {isAdmin && <AwsConnector />}
          {!restricted && <section className="panel">
            <h2>Campaigns (24 h)</h2>
            {(campaigns.data?.items ?? []).length === 0 && <p className="empty">No attacker reached several customers or guards.</p>}
            <ul className={styles.list}>
              {(campaigns.data?.items ?? []).map(c => <li key={c.attackerId}>
                <button className="link mono" onClick={() => onFocus(c.attackerId)}>{c.ip}</button>
                <span className="cap"> {c.tenants} customers · {c.guards} guards · {c.attempts} attempts</span></li>)}
            </ul>
          </section>}
        </aside>
      </div>
    </div>
  )
}

/** Links to the evidence behind a node through pages the role can already open. */
function Evidence({ node, isAdmin, restricted }: { node: GraphNode; isAdmin: boolean; restricted: boolean }) {
  const links: { to: string; text: string }[] = []
  if (node.type === 'Server') links.push({ to: `/incidents?serverId=${node.key}`, text: 'Incidents on this server' })
  if (node.type === 'AttackerIp' || node.type === 'IpAddress') links.push({ to: `/incidents?search=${node.key}`, text: 'Incidents mentioning this IP' })
  if (node.type === 'Mailbox' || node.type === 'Domain') links.push({ to: '/mail', text: 'Mail Guard activity' })
  if (node.type === 'Site') links.push({ to: '/web', text: 'Web Guard activity' })
  if (node.type === 'SipTrunk') links.push({ to: '/voice', text: 'Voice Guard activity' })
  if (node.type === 'Container' || node.type === 'Vulnerability') links.push({ to: '/container', text: 'Docker Guard findings' })
  if (isAdmin && !restricted) links.push({ to: '/settings/audit', text: 'Audit log' })
  if (restricted) return links.length ? <p className="cap"><Link to="/incidents">Your incidents</Link></p> : null
  return <p className={styles.evidence}>{links.map(l => <Link key={l.to} to={l.to}>{l.text}</Link>)}</p>
}

/** Read-only AWS connector settings (GRAPH-ROADMAP G4.4). */
function AwsConnector() {
  const qc = useQueryClient()
  const settings = useQuery({ queryKey: ['graph-aws'], queryFn: api.awsSettings })
  const [role, setRole] = useState<string | null>(null)
  const [regions, setRegions] = useState<string | null>(null)
  const save = useMutation({
    mutationFn: () => api.saveAws(role ?? settings.data?.roleArn ?? '', (regions ?? settings.data?.regions.join(',') ?? '').split(',')),
    onSuccess: () => qc.invalidateQueries({ queryKey: ['graph-aws'] }),
  })
  const status = settings.data?.status
  return (
    <section className="panel">
      <h2>AWS connector (read-only)</h2>
      <p className="cap">Create an IAM role that trusts Kella's account with external ID
        <span className="mono"> {settings.data?.externalId ?? 'shown after saving'}</span> and allows only: {settings.data?.permissions.join(', ')}.</p>
      <div className={styles.filters}>
        <input aria-label="Role ARN" placeholder="arn:aws:iam::123456789012:role/kella-read-only" value={role ?? settings.data?.roleArn ?? ''}
          onChange={e => setRole(e.target.value)} />
        <input aria-label="Regions" placeholder="ap-south-1,us-east-1" value={regions ?? settings.data?.regions.join(',') ?? ''}
          onChange={e => setRegions(e.target.value)} />
        <button className="btn" disabled={save.isPending} onClick={() => save.mutate()}>Save</button>
      </div>
      {save.error && <p className="cap">{save.error.message}</p>}
      {status && <p className="cap">Last attempt {timeAgo(status.lastAttemptAt)} · {status.state}{status.error && `: ${status.error}`} ·
        {' '}{status.instances} instances, {status.securityGroups} security groups, {status.loadBalancers} load balancers, {status.roles} roles</p>}
    </section>
  )
}
