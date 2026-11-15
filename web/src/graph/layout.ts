// Pure Risk Map helpers (no React), shared by the page and its node tests.

export interface GraphNodeView {
  id: string
  type: string
  key: string
  properties: Record<string, string>
  tenantId: string | null
  lastSeen: string
}

export interface GraphEdgeView {
  id: string
  type: string
  from: string
  to: string
  count: number
  lastSeen: string
}

export interface Placed { node: GraphNodeView; x: number; y: number; ring: number }

export const typeOrder = ['Tenant', 'Workspace', 'Mailbox', 'Domain', 'Site', 'SipTrunk', 'Container', 'Server',
  'CloudInstance', 'LoadBalancer', 'SecurityGroup', 'IamRole', 'Service', 'Port', 'IpAddress', 'Vulnerability', 'AttackerIp']

export function label(node: GraphNodeView): string {
  return node.properties.name ?? node.properties.identifier ?? node.key
}

/** Breadth-first rings around the focus node; deterministic order inside each ring. */
export function rings(focus: string, nodes: GraphNodeView[], edges: GraphEdgeView[]): Map<string, number> {
  const ids = new Set(nodes.map(n => n.id))
  const adjacent = new Map<string, string[]>()
  for (const e of edges) {
    if (!ids.has(e.from) || !ids.has(e.to)) continue
    if (!adjacent.has(e.from)) adjacent.set(e.from, [])
    if (!adjacent.has(e.to)) adjacent.set(e.to, [])
    adjacent.get(e.from)!.push(e.to)
    adjacent.get(e.to)!.push(e.from)
  }
  const depth = new Map<string, number>()
  if (!ids.has(focus)) return depth
  depth.set(focus, 0)
  let frontier = [focus]
  while (frontier.length) {
    const next: string[] = []
    for (const id of frontier)
      for (const other of adjacent.get(id) ?? [])
        if (!depth.has(other)) { depth.set(other, depth.get(id)! + 1); next.push(other) }
    frontier = next
  }
  // Disconnected nodes (e.g. loaded by search) go on the outermost ring.
  const outer = Math.max(0, ...depth.values()) + 1
  for (const n of nodes) if (!depth.has(n.id)) depth.set(n.id, outer)
  return depth
}

/** Radial layout: the focus in the centre, each ring further out, ordered by node type then label. */
export function layout(focus: string, nodes: GraphNodeView[], edges: GraphEdgeView[], width: number, height: number): Placed[] {
  const depth = rings(focus, nodes, edges)
  const byRing = new Map<number, GraphNodeView[]>()
  for (const n of nodes) {
    const ring = depth.get(n.id) ?? 0
    if (!byRing.has(ring)) byRing.set(ring, [])
    byRing.get(ring)!.push(n)
  }
  const maxRing = Math.max(1, ...byRing.keys())
  const radius = Math.min(width, height) / 2 - 40
  const placed: Placed[] = []
  for (const [ring, members] of [...byRing.entries()].sort((a, b) => a[0] - b[0])) {
    members.sort((a, b) => typeOrder.indexOf(a.type) - typeOrder.indexOf(b.type) || label(a).localeCompare(label(b)) || a.id.localeCompare(b.id))
    const r = ring === 0 ? 0 : (radius * ring) / maxRing
    members.forEach((node, i) => {
      const angle = (2 * Math.PI * i) / members.length - Math.PI / 2 + ring * 0.35
      placed.push({ node, ring, x: width / 2 + r * Math.cos(angle), y: height / 2 + r * Math.sin(angle) })
    })
  }
  return placed
}

export interface Filters { types: Set<string>; minRisk: number; attackedWithinDays: number | null }

/** Applies type, risk and attack-recency filters; the focus node always stays visible. */
export function visible(focus: string, nodes: GraphNodeView[], edges: GraphEdgeView[], filters: Filters,
  risk: Map<string, number>, now: number): { nodes: GraphNodeView[]; edges: GraphEdgeView[] } {
  const attackedSince = filters.attackedWithinDays === null ? null : now - filters.attackedWithinDays * 86_400_000
  const recentlyAttacked = new Set(edges.filter(e => e.type === 'attacked_by' && attackedSince !== null &&
    Date.parse(e.lastSeen) >= attackedSince).flatMap(e => [e.from, e.to]))
  const keep = nodes.filter(n => n.id === focus || (
    (filters.types.size === 0 || filters.types.has(n.type)) &&
    (filters.minRisk === 0 || (risk.get(n.id) ?? 0) >= filters.minRisk) &&
    (attackedSince === null || recentlyAttacked.has(n.id))))
  const ids = new Set(keep.map(n => n.id))
  return { nodes: keep, edges: edges.filter(e => ids.has(e.from) && ids.has(e.to)) }
}

/** Merges a newly loaded neighborhood into what is already on screen (progressive loading). */
export function merge<T extends { id: string }>(current: T[], incoming: T[]): T[] {
  const seen = new Map(current.map(item => [item.id, item]))
  for (const item of incoming) seen.set(item.id, item)
  return [...seen.values()]
}

export function riskLevel(score: number): 'high' | 'medium' | 'low' {
  return score >= 70 ? 'high' : score >= 40 ? 'medium' : 'low'
}
