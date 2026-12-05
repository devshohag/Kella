// Build web first, then from repo root: node web/tests/mail-security.browser.mjs
// Real Chrome interaction against deterministic HTTP fixtures; backend/native-agent tests cover the real APIs.
import assert from 'node:assert/strict'
import { spawn } from 'node:child_process'
import { createServer } from 'node:http'
import { mkdir, mkdtemp, readFile, writeFile } from 'node:fs/promises'
import { extname, join, resolve, sep } from 'node:path'
import { tmpdir } from 'node:os'
import { setTimeout as delay } from 'node:timers/promises'

const dist = resolve('web/dist'), output = resolve('out/mail-security-browser')
await mkdir(output, { recursive: true })
let role = 'Owner', restricted = false, fail = false, ambiguous = false
const requests = [], actions = []
const now = () => new Date().toISOString()
const attrs = { adapter: 'generic-filter', subject: 'Suspicious invoice', sender: 'sender@example.test', recipient: 'alice@example.test', messageId: 'q1', revision: 'r1', score: '9', verdict: 'quarantined', state: 'held', category: 'phishing', reasons: JSON.stringify([{ code: 'URL_REPUTATION', score: 9, description: 'Known suspicious destination' }]) }
const message = { id: 'message1', serverId: 'mail-server', ts: now(), attrs }
const health = { id: 'health1', serverId: 'mail-server', ts: now(), stale: false, attrs: { adapter: 'generic-filter', status: 'available', capabilities: 'verdicts,quarantine,release,policy', policyVersion: 'p1', spamThreshold: '5', rejectThreshold: '12' } }
const types = { '.js': 'text/javascript', '.css': 'text/css', '.woff2': 'font/woff2', '.svg': 'image/svg+xml', '.html': 'text/html' }
const server = createServer(async (req, res) => {
  const url = new URL(req.url, 'http://localhost'), path = url.pathname
  const json = (status, value) => res.writeHead(status, { 'Content-Type': 'application/json' }).end(JSON.stringify(value))
  try {
    if (path.startsWith('/api/')) {
      const chunks = []; for await (const chunk of req) chunks.push(chunk)
      const body = Buffer.concat(chunks).toString()
      requests.push({ path, query: Object.fromEntries(url.searchParams), method: req.method, body })
      if (path === '/api/auth/me') return json(200, { id: 'owner', role, restricted, email: 'team@example.test', name: 'Mail operator', organizationName: 'Fixture' })
      if (path === '/api/mail-security' && fail) return json(503, { title: 'Filter dashboard temporarily unavailable' })
      if (path === '/api/mail-security') return json(200, {
        messages: url.searchParams.get('offset') === '100' ? [] : [{ ...message, ambiguous }], filters: restricted ? [] : [{ ...health, ambiguous }],
        totals: ambiguous ? { unresolved: 1 } : { quarantined: 1 }, categories: { phishing: 1 }, hourly: [{ at: now(), count: 1 }],
        customers: [{ id: 'customer1', name: 'Alice customer' }], actions, truncated: false, hasMore: url.searchParams.get('offset') !== '100',
      })
      if (path === '/api/mail-security/messages/message1') return json(200, { message: { ...message, ambiguous }, actions: actions.filter(a => a.kind === 'release_filter_message') })
      if (path === '/api/servers') return json(200, [{ id: 'mail-server', name: 'Mail server', detected: ['postgresql', 'redis'], capabilities: {}, guards: ['mail', 'database'] }])
      if (path === '/api/guards/infrastructure/database/mail-server') return json(200, { inventory: [], activity: [], actions: [], capabilities: {} })
      if (path === '/api/guards/mail') return json(200, { restricted: false, events: [], hourly: { start: now(), series: [] }, incidents: [], assets: [], customers: [], reputation: [], reputationHistory: [], queueHistory: [], pendingActions: [], spamhausConfigured: false, servers: [{ id: 'mail-server', name: 'Mail server', mailSetup: { detected: ['postfix', 'dovecot'], logSource: 'needs-configuration' } }] })
      if (path === '/api/workspaces' || path === '/api/tenants') return json(200, [])
      if (path.endsWith('/release') || path.endsWith('/policy')) {
        const id = 'action' + actions.length
        actions.unshift({ id, kind: path.endsWith('/release') ? 'release_filter_message' : 'update_filter_policy', label: path.endsWith('/release') ? 'Release quarantined message' : 'Update mail filter thresholds', status: 'PendingApproval', createdAt: now() })
        return json(200, { id })
      }
      if (path.startsWith('/api/actions/')) {
        const action = actions.find(a => path.includes('/' + a.id + '/'))
        action.status = path.endsWith('/approve') ? 'Queued' : 'Rejected'
        return json(200, {})
      }
      return json(404, { title: 'Fixture route not found' })
    }
    const file = extname(path) ? resolve(dist, '.' + path) : join(dist, 'index.html')
    if (!file.startsWith(dist + sep)) return res.writeHead(404).end()
    res.writeHead(200, { 'Content-Type': types[extname(file)] ?? 'application/octet-stream' }).end(await readFile(file))
  } catch (error) { res.destroy(error) }
})
await new Promise(ok => server.listen(0, '127.0.0.1', ok))
const base = 'http://127.0.0.1:' + server.address().port
const profile = await mkdtemp(join(tmpdir(), 'kella-mail-ui-'))
const chrome = spawn(process.env.CHROME_PATH ?? 'C:/Program Files/Google/Chrome/Application/chrome.exe', ['--headless=new', '--disable-gpu', '--no-first-run', '--remote-debugging-port=0', '--user-data-dir=' + profile, 'about:blank'], { windowsHide: true, stdio: 'ignore' })
let ws
try {
  let port
  for (let i = 0; i < 100 && !port; i++) { try { port = (await readFile(join(profile, 'DevToolsActivePort'), 'utf8')).split(/\r?\n/)[0] } catch { await delay(150) } }
  assert.ok(port, 'Chrome started (set CHROME_PATH for another installation)')
  const [target] = await (await fetch('http://127.0.0.1:' + port + '/json/list')).json()
  ws = new WebSocket(target.webSocketDebuggerUrl)
  await new Promise((ok, fail) => { ws.onopen = ok; ws.onerror = fail })
  let id = 0
  const pending = new Map(), errors = []
  ws.onmessage = e => {
    const r = JSON.parse(e.data)
    if (pending.has(r.id)) { const [ok, fail] = pending.get(r.id); pending.delete(r.id); if (r.error) fail(Error(r.error.message)); else ok(r.result) }
    if (r.method === 'Runtime.exceptionThrown') errors.push(r.params.exceptionDetails.exception?.description ?? r.params.exceptionDetails.text)
  }
  const cdp = (method, params = {}) => new Promise((ok, fail) => { const key = ++id; pending.set(key, [ok, fail]); ws.send(JSON.stringify({ id: key, method, params })) })
  const ev = async expression => (await cdp('Runtime.evaluate', { expression, awaitPromise: true, returnByValue: true })).result.value
  const text = 'document.body.innerText'
  async function until(expression) { for (let i = 0; i < 100; i++) { if (await ev(expression)) return; await delay(100) } throw Error('Timed out: ' + expression + '\n' + await ev(text) + '\n' + JSON.stringify(errors)) }
  async function click(label, selector = 'button') {
    await until('[...document.querySelectorAll(' + JSON.stringify(selector) + ')].some(e=>e.textContent.trim()===' + JSON.stringify(label) + '&&!e.disabled)')
    assert.ok(await ev('(()=>{const e=[...document.querySelectorAll(' + JSON.stringify(selector) + ')].find(e=>e.textContent.trim()===' + JSON.stringify(label) + ');if(!e||e.disabled)return false;e.click();return true})()'), label)
  }
  async function screenshot(name) { await ev('document.fonts.ready.then(()=>true)'); const r = await cdp('Page.captureScreenshot', { format: 'png' }); await writeFile(join(output, name), Buffer.from(r.data, 'base64')) }
  async function open() { await cdp('Page.navigate', { url: base + '/mail/security' }); await until(text + '.includes("Observed messages")'); await until(text + '.includes("Suspicious invoice")') }
  await cdp('Page.enable'); await cdp('Runtime.enable')
  await cdp('Emulation.setDeviceMetricsOverride', { width: 1440, height: 1000, deviceScaleFactor: 1, mobile: false })
  await open(); await screenshot('overview.png')
  await click('Quarantine')
  await until(text + '.includes("Held messages")')
  await click('Suspicious invoice'); await until(text + '.includes("Known suspicious destination")')
  await click('Request release'); await until(text + '.includes("PendingApproval")')
  // Explicit user confirmation is handled via the browser dialog, not bypassed.
  ws.addEventListener('message', e => { const r = JSON.parse(e.data); if (r.method === 'Page.javascriptDialogOpening') cdp('Page.handleJavaScriptDialog', { accept: true }) })
  await click('Approve'); await until(text + '.includes("Queued")')
  const approval = requests.find(r => r.path.endsWith('/approve'))
  assert.equal(JSON.parse(approval.body).confirmDestructive, true)
  assert.ok(requests.some(r => r.query.held === 'true'), 'Quarantine requested server-side held filter')
  await screenshot('quarantine-detail.png')
  await click('Filter settings'); await until(text + '.includes("Connected filters")')
  await click('Request policy change'); await until(text + '.includes("PendingApproval")')
  const policy = JSON.parse(requests.find(r => r.path.endsWith('/policy')).body)
  assert.deepEqual(policy, { expectedVersion: 'p1', spamThreshold: 5, rejectThreshold: 12 })
  await click('Reject'); await until(text + '.includes("Rejected")'); await screenshot('policy.png')
  await click('Messages'); await click('Next')
  await until(text + '.includes("No matching mail observations.")')
  assert.ok(requests.some(r => r.query.offset === '100'), 'Pagination is passed to server')
  await click('Previous'); await until(text + '.includes("Suspicious invoice")')
  await ev('(()=>{const e=[...document.querySelectorAll("label")].find(e=>e.textContent.startsWith("Customer")).querySelector("select");e.value="customer1";e.dispatchEvent(new Event("change",{bubbles:true}))})()')
  await until('[...document.querySelectorAll("a")].find(a=>a.textContent==="Download CSV report").href.includes("customer1")')
  assert.ok(requests.some(r => r.query.tenantId === 'customer1'), 'Customer scope sent to API')
  role = 'Viewer'; restricted = true
  await open(); await click('Quarantine'); await click('Suspicious invoice'); await until(text + '.includes("Known suspicious destination")')
  assert.equal(await ev('[...document.querySelectorAll("button")].some(e=>e.textContent.includes("Request release"))'), false)
  await click('Filter settings'); await until(text + '.includes("No filter status is visible")')
  assert.equal(await ev('[...document.querySelectorAll("button")].some(e=>e.textContent.includes("Approve")||e.textContent.includes("Request policy"))'), false)
  assert.ok(await ev('[...document.querySelectorAll("nav a")].some(e=>e.textContent==="Mail security")'), 'Scoped user can discover mail evidence')
  await cdp('Emulation.setDeviceMetricsOverride', { width: 390, height: 844, deviceScaleFactor: 1, mobile: true })
  await open(); assert.ok(await ev('document.documentElement.scrollWidth<=390'), 'Narrow viewport has no document overflow'); await screenshot('mobile.png')
  role = 'Owner'; restricted = false; ambiguous = true
  await open(); await until(text + '.includes("conflicting revisions")')
  await click('Quarantine'); await click('Suspicious invoice'); await until(text + '.includes("Release is disabled")')
  assert.equal(await ev('[...document.querySelectorAll("button")].some(e=>e.textContent.includes("Request release"))'), false)
  await click('Filter settings'); await until(text + '.includes("Review required")')
  assert.equal(await ev('[...document.querySelectorAll("button")].some(e=>e.textContent.includes("Request policy change"))'), false)
  await cdp('Emulation.setDeviceMetricsOverride', { width: 1440, height: 1000, deviceScaleFactor: 1, mobile: false })
  await cdp('Page.navigate', { url: base + '/mail' }); await until(text + '.includes("Mail collection needs attention")')
  await screenshot('mail-source-setup.png')
  await cdp('Page.navigate', { url: base + '/database' }); await until(text + '.includes("No fresh database health")')
  await until(text + '.includes("Redis health collection is not supported")'); await screenshot('database-source-setup.png')
  fail = true
  await cdp('Page.navigate', { url: base + '/mail/security' })
  await until(text + '.includes("Filter dashboard temporarily unavailable")')
  assert.deepEqual(errors, [], 'No browser runtime exceptions')
  console.log('Mail UI: overview, quarantine/detail, release approval confirmation, policy rejection, pagination, scoped CSV/navigation, Viewer restrictions, mobile and failure state passed.')
} finally { ws?.close(); chrome.kill(); server.closeAllConnections(); server.close() }
