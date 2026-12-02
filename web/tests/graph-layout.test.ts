import { strict as assert } from 'node:assert'
import { test } from 'node:test'
import { layout, merge, rings, summarize, visible, type GraphEdgeView, type GraphNodeView } from '../src/graph/layout.ts'

const node = (id: string, type: string, extra: Partial<GraphNodeView> = {}): GraphNodeView =>
  ({ id, type, key: id, properties: {}, tenantId: null, lastSeen: '2026-11-15T00:00:00Z', ...extra })
const edge = (id: string, type: string, from: string, to: string, lastSeen = '2026-11-15T00:00:00Z'): GraphEdgeView =>
  ({ id, type, from, to, count: 1, lastSeen })

test('dense attack maps remain bounded without losing member identities or attack counts', () => {
  const nodes = [node('focus', 'Server'), ...Array.from({ length: 9999 }, (_, i) => node(`attacker-${i}`, 'AttackerIp'))]
  const edges = nodes.slice(1).map((n, i) => edge(`e${i}`, 'attacked_by', 'focus', n.id))
  const grouped = summarize('focus', nodes, edges, ['attacker-9998'])
  assert.ok(grouped.nodes.length <= 37)
  assert.ok(grouped.nodes.some(n => n.id === 'attacker-9998'))
  const hidden = [...grouped.groups.values()].flatMap(group => group.members)
  assert.equal(hidden.length + grouped.nodes.filter(n => n.type !== 'Summary').length, nodes.length)
  assert.equal(new Set(hidden.map(n => n.id)).size, hidden.length)
  assert.equal(grouped.edges.reduce((sum, e) => sum + e.count, 0), 9999)
  const reversed = summarize('focus', [...nodes].reverse(), [...edges].reverse(), ['attacker-9998'])
  assert.deepEqual(grouped.nodes.map(n => n.id), reversed.nodes.map(n => n.id))
})

test('rings place the focus at 0 and are cycle safe', () => {
  const nodes = [node('m', 'Mailbox'), node('s', 'Server'), node('ip', 'IpAddress'), node('b', 'Mailbox'), node('x', 'AttackerIp')]
  const edges = [edge('1', 'hosted_on', 'm', 's'), edge('2', 'sends_via_ip', 'm', 'ip'), edge('3', 'hosted_on', 'b', 's'),
    edge('4', 'sends_via_ip', 'b', 'ip')]
  const depth = rings('m', nodes, edges)
  assert.deepEqual([depth.get('m'), depth.get('s'), depth.get('ip'), depth.get('b'), depth.get('x')], [0, 1, 1, 2, 3])
})

test('layout is deterministic and centred on the focus', () => {
  const nodes = [node('b', 'Mailbox'), node('s', 'Server'), node('m', 'Mailbox')]
  const edges = [edge('1', 'hosted_on', 'm', 's'), edge('2', 'hosted_on', 'b', 's')]
  const first = layout('m', nodes, edges, 800, 600)
  assert.deepEqual(first, layout('m', [...nodes].reverse(), edges, 800, 600).sort((a, b) =>
    first.findIndex(p => p.node.id === a.node.id) - first.findIndex(p => p.node.id === b.node.id)))
  const centre = first.find(p => p.node.id === 'm')!
  assert.deepEqual([centre.x, centre.y], [400, 300])
})

test('filters keep the focus and drop edges to hidden nodes', () => {
  const now = Date.parse('2026-11-15T12:00:00Z')
  const nodes = [node('m', 'Mailbox'), node('s', 'Server'), node('x', 'AttackerIp'), node('old', 'AttackerIp')]
  const edges = [edge('1', 'hosted_on', 'm', 's'), edge('2', 'attacked_by', 's', 'x', '2026-11-15T10:00:00Z'),
    edge('3', 'attacked_by', 's', 'old', '2026-10-01T00:00:00Z')]
  const byType = visible('m', nodes, edges, { types: new Set(['Server']), minRisk: 0, attackedWithinDays: null }, new Map(), now)
  assert.deepEqual(byType.nodes.map(n => n.id), ['m', 's'])
  assert.deepEqual(byType.edges.map(e => e.id), ['1'])
  const recent = visible('m', nodes, edges, { types: new Set(), minRisk: 0, attackedWithinDays: 1 }, new Map(), now)
  assert.deepEqual(recent.nodes.map(n => n.id).sort(), ['m', 's', 'x'])
  const risky = visible('m', nodes, edges, { types: new Set(), minRisk: 70, attackedWithinDays: null }, new Map([['s', 80]]), now)
  assert.deepEqual(risky.nodes.map(n => n.id), ['m', 's'])
})

test('10,000 nodes lay out within the render budget', () => {
  const nodes = [node('focus', 'Server'), ...Array.from({ length: 9_999 }, (_, i) => node(`n${i}`, 'Mailbox'))]
  const edges = nodes.slice(1).map((n, i) => edge(`e${i}`, 'hosted_on', n.id, 'focus'))
  const started = performance.now()
  const placed = layout('focus', nodes, edges, 1200, 800)
  const elapsed = performance.now() - started
  assert.equal(placed.length, 10_000)
  assert.ok(elapsed < 1000, `layout took ${elapsed} ms`)
})

test('merge keeps one copy per id with the newest data', () => {
  assert.deepEqual(merge([{ id: 'a', v: 1 }, { id: 'b', v: 1 }], [{ id: 'b', v: 2 }, { id: 'c', v: 1 }]),
    [{ id: 'a', v: 1 }, { id: 'b', v: 2 }, { id: 'c', v: 1 }])
})
