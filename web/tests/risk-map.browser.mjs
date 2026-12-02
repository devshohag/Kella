// From repository root after web build: node web/tests/risk-map.browser.mjs
import assert from 'node:assert/strict'
import { createServer } from 'node:http'
import { spawn } from 'node:child_process'
import { mkdir, mkdtemp, readFile, writeFile } from 'node:fs/promises'
import { extname, join, resolve, sep } from 'node:path'
import { tmpdir } from 'node:os'
import { setTimeout as delay } from 'node:timers/promises'

const dist = resolve('web/dist'), output = resolve('out/risk-map-browser')
await mkdir(output, { recursive: true })
const now = new Date().toISOString()
const node = (id, type, name) => ({ id, type, key: name, properties: { name }, tenantId: null, firstSeen: now, lastSeen: now })
const nodes = [node('focus', 'Server', 'Central server'), ...Array.from({ length: 2000 }, (_, i) => node('ip-' + i, 'AttackerIp', '192.0.' + Math.floor(i / 256) + '.' + i % 256))]
const edges = nodes.slice(1).map((n, i) => ({ id: 'edge-' + i, from: 'focus', to: n.id, type: 'attacked_by', count: i + 1, lastSeen: now }))
const server = createServer(async (req, res) => {
  const path = new URL(req.url, 'http://localhost').pathname
  const json = value => res.writeHead(200, { 'Content-Type': 'application/json' }).end(JSON.stringify(value))
  try {
    if (path === '/api/auth/me') return json({ id: 'owner', name: 'Operator', email: 'fixture@example.test', role: 'Owner', restricted: false })
    if (path === '/api/graph/status') return json({ enabled: true, nodes: nodes.length, edges: edges.length, reconciledAt: now })
    if (path.endsWith('/neighborhood')) return json({ nodes: nodes.map(node => ({ node, depth: node.id === 'focus' ? 0 : 1 })), edges, truncated: false })
    if (path === '/api/graph/nodes') return json([])
    if (path === '/api/settings/graph/aws') return json({ roleArn: null, regions: [], externalId: null, status: null, permissions: [] })
    if (path.startsWith('/api/graph/')) return json({ items: [], computedAt: now, cursor: null })
    if (path.startsWith('/api/')) return json([])
    const file = extname(path) ? resolve(dist, '.' + path) : join(dist, 'index.html')
    if (!file.startsWith(dist + sep)) return res.writeHead(404).end()
    const types = { '.js': 'text/javascript', '.css': 'text/css', '.html': 'text/html', '.woff2': 'font/woff2' }
    res.writeHead(200, { 'Content-Type': types[extname(file)] ?? 'application/octet-stream' }).end(await readFile(file))
  } catch { res.destroy() }
})
await new Promise(ok => server.listen(0, '127.0.0.1', ok))
const base = 'http://127.0.0.1:' + server.address().port
const profile = await mkdtemp(join(tmpdir(), 'kella-risk-map-'))
const chrome = spawn(process.env.CHROME_PATH ?? 'C:/Program Files/Google/Chrome/Application/chrome.exe',
  ['--headless=new', '--disable-gpu', '--no-first-run', '--remote-debugging-port=0', '--user-data-dir=' + profile, 'about:blank'],
  { windowsHide: true, stdio: 'ignore' })
let ws
try {
  let port
  for (let i = 0; i < 100 && !port; i++) { try { port = (await readFile(join(profile, 'DevToolsActivePort'), 'utf8')).split(/\r?\n/)[0] } catch { await delay(150) } }
  assert.ok(port, 'Chrome started')
  const [target] = await (await fetch('http://127.0.0.1:' + port + '/json/list')).json()
  ws = new WebSocket(target.webSocketDebuggerUrl)
  await new Promise((ok, fail) => { ws.onopen = ok; ws.onerror = fail })
  let id = 0
  const pending = new Map(), errors = []
  ws.onmessage = e => {
    const r = JSON.parse(e.data)
    if (pending.has(r.id)) { const [ok, fail] = pending.get(r.id); pending.delete(r.id); if (r.error) fail(Error(r.error.message)); else ok(r.result) }
    if (r.method === 'Runtime.exceptionThrown') errors.push(r.params.exceptionDetails.text)
  }
  const cdp = (method, params = {}) => new Promise((ok, fail) => { const key = ++id; pending.set(key, [ok, fail]); ws.send(JSON.stringify({ id: key, method, params })) })
  const ev = async expression => (await cdp('Runtime.evaluate', { expression, awaitPromise: true, returnByValue: true })).result.value
  async function until(expression) { for (let i = 0; i < 100; i++) { if (await ev(expression)) return; await delay(100) } throw Error('Timed out: ' + expression + ': ' + await ev('document.body.innerText')) }
  await cdp('Page.enable'); await cdp('Runtime.enable')
  await cdp('Emulation.setDeviceMetricsOverride', { width: 1440, height: 1000, deviceScaleFactor: 1, mobile: false })
  await cdp('Page.navigate', { url: base + '/risk-map?node=focus' })
  await until('document.querySelectorAll("svg[aria-label=\'Risk Map\'] g[role=button]").length>0')
  assert.ok(await ev('document.querySelectorAll("svg[aria-label=\'Risk Map\'] g[role=button]").length<=40'), 'Dense graph has bounded SVG node count')
  assert.ok(await ev('document.querySelectorAll("svg[aria-label=\'Risk Map\'] text").length<=8'), 'No overlapping cloud of IP labels')
  await ev('document.fonts.ready.then(()=>true)')
  const screenshot = await cdp('Page.captureScreenshot', { format: 'png' })
  await writeFile(join(output, 'dense-map.png'), Buffer.from(screenshot.data, 'base64'))
  await ev('document.querySelector("g[aria-label^=\'Summary:\']").dispatchEvent(new MouseEvent("click",{bubbles:true}))')
  await until('document.body.innerText.includes("Next members")')
  await ev('[...document.querySelectorAll("button")].find(b=>b.textContent==="Next members").click()')
  await until('document.body.innerText.includes("page 2")')
  await ev('(()=>{const input=[...document.querySelectorAll("label")].find(e=>e.textContent.startsWith("Find a member")).querySelector("input");Object.getOwnPropertyDescriptor(HTMLInputElement.prototype,"value").set.call(input,"192.0.7.207");input.dispatchEvent(new Event("input",{bubbles:true}))})()')
  await until('document.body.innerText.includes("1 matching members")')
  await ev('[...document.querySelectorAll("button")].find(b=>b.textContent==="Open map").click()')
  await until('location.search.includes("ip-1999")')
  await until('document.querySelector("g[aria-label=\'AttackerIp: 192.0.7.207\'] circle")?.getAttribute("r")==="14"')
  assert.deepEqual(errors, [])
  console.log('Dense Risk Map browser checks passed: bounded nodes/labels, group paging/search, focus navigation and no runtime errors.')
} finally { ws?.close(); chrome.kill(); server.closeAllConnections(); server.close() }
