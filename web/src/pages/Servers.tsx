import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useEffect, useRef, useState } from 'react'
import { Link, useSearchParams } from 'react-router-dom'
import { api, timeAgo, type ContainerRow, type CveExposure, type EnrollmentKey, type ServerListItem, type SoftwarePackage } from '../api'
import { ServerMetrics, ServerUsageBars } from './ServerMetrics'
import { ServerFileChanges } from './ServerFileChanges'
import styles from './Servers.module.css'
import { diagnosticChecksForEdition, type Edition } from '../edition'

type Step = { label: string; status: 'waiting' | 'done' | 'active' }

function WindowsActivity({ serverId }: { serverId: string }) {
  const [open, setOpen] = useState(false)
  const activity = useQuery({ queryKey: ['windowsActivity', serverId], queryFn: () => api.windowsActivity(serverId), enabled: open })
  return <details onToggle={event => setOpen(event.currentTarget.open)}>
    <summary>Windows activity</summary>
    {activity.isPending && <p>Loading activity…</p>}
    {activity.error && <p role="alert">{activity.error.message}</p>}
    {activity.data?.length === 0 && <p>No Windows activity reported in the last seven days.</p>}
    {!!activity.data?.length && <ul>{activity.data.map(event => {
      const label = event.attrs.signal ?? event.attrs.status ?? (event.type === 'server.windows_rdp_succeeded' ? 'Remote Desktop login' : 'Remote Desktop login failure')
      const details = [event.attrs.name, event.sourceIp, event.attrs.threatId && `Threat ${event.attrs.threatId}`].filter(Boolean)
      return <li key={event.id}>{label.replaceAll('-', ' ')}{details.length > 0 && ` · ${details.join(' · ')}`} · {timeAgo(event.ts)}</li>
    })}</ul>}
  </details>
}

function ServerDiagnostics({ server, edition }: { server: ServerListItem; edition: Edition | undefined }) {
  const [name, setName] = useState('proc')
  const windows = server.capabilities?.['platform.windows'] === 'available'
  const run = useMutation({ mutationFn: () => api.runDiagnostic(server.id, name) })
  const result = useQuery({
    queryKey: ['diagnostic', server.id, run.data?.id],
    queryFn: () => api.diagnostic(server.id, run.data!.id),
    enabled: !!run.data,
    refetchInterval: query => query.state.data && query.state.data.status !== 'Queued' ? false : 2000,
  })
  return <details>
    <summary>Diagnostics</summary>
    <label>Check <select value={name} onChange={e => setName(e.target.value)}>
      {diagnosticChecksForEdition(edition, windows).map(check =>
        <option key={check.value} value={check.value}>{check.label}</option>)}
    </select></label>
    <button className="btn" disabled={server.status !== 'Online' || run.isPending || (!!run.data && (!result.data || result.data.status === 'Queued') && !result.isError)}
      onClick={() => run.mutate()}>Run check</button>
    {run.error && <p role="alert">{run.error.message}</p>}
    {result.error && <p role="alert">{result.error.message}</p>}
    {run.data && <p role="status">{result.data?.status ?? 'Queued'}{result.data?.output && ` · ${result.data.output}`}</p>}
  </details>
}

function parseJson<T>(raw: string | null | undefined, fallback: T): T {
  try { return JSON.parse(raw ?? '') as T } catch { return fallback }
}

function autoBlockPill(server: ServerListItem) {
  const nft = server.capabilities?.['executor.nft']
  if (nft === 'unavailable-monitor-only') return <span className="pill warn" title="Monitoring and alerts work, but attacking IPs cannot be blocked automatically (nftables unavailable)">Monitor-only — no auto-block</span>
  if (nft === 'needs-configuration' || nft === 'permission-denied')
    return <span className="pill crit" title={`Auto-block is not active (${nft.replaceAll('-', ' ')}). Check the agent config.`}>Auto-block off</span>
  if (nft === 'available') return <span className="pill ok" title="Attacking IPs are blocked automatically on this server">Auto-block on</span>
  return null
}

function HealthPills({ server }: { server: ServerListItem }) {
  const containers = parseJson<ContainerRow[]>(server.containersJson, [])
  const exposures = parseJson<CveExposure[]>(server.cveExposuresJson, [])
  const down = containers.filter(c => c.state !== 'running')
  const [now] = useState(() => Date.now())
  const paused = server.pausedUntil && new Date(server.pausedUntil).getTime() > now
  return (
    <div className={styles.pillStack}>
      {server.servicesCheckedAt && (server.failedServices?.length
        ? <span className="pill crit" title={`These services have crashed or failed to start: ${server.failedServices.join(', ')}`}>{server.failedServices.length} failed service{server.failedServices.length > 1 ? 's' : ''}</span>
        : <span className="pill ok" title="No crashed or failed services on this server">Services OK</span>)}
      {(server.softwareCheckedAt || exposures.length > 0) && (exposures.length
        ? <span className="pill crit" title="Installed software matches vulnerabilities that are known to be exploited — update the listed packages">{exposures.length} known-exploited CVE{exposures.length > 1 ? 's' : ''}</span>
        : <span className="pill ok" title="Installed software was checked against the CISA known-exploited list — nothing matched">No known-exploited CVEs</span>)}
      {autoBlockPill(server)}
      {server.containersCheckedAt && containers.length > 0 && (down.length
        ? <span className="pill crit" title={`These Docker containers are not running: ${down.map(c => `${c.name} (${c.state})`).join(', ')}`}>{down.length} container{down.length > 1 ? 's' : ''} down</span>
        : <span className="pill ok" title="All Docker containers on this server are running">{containers.length} containers running</span>)}
      {paused && <span className="pill warn" title="Alerts for this server are paused during maintenance">Maintenance — alerts paused</span>}
    </div>
  )
}

function MaintenanceButton({ server }: { server: ServerListItem }) {
  const queryClient = useQueryClient()
  const pause = useMutation({
    mutationFn: (minutes: number) => api.pauseServer(server.id, minutes),
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ['servers'] }),
  })
  const [now] = useState(() => Date.now())
  const paused = server.pausedUntil && new Date(server.pausedUntil).getTime() > now
  return (
    <>
      <button className="btn" disabled={pause.isPending}
        title={paused ? `Alerts are paused until ${new Date(server.pausedUntil!).toLocaleString()}. Click to resume alerts now.` : 'Planned work? Pause alerts for this server for 1 hour so you are not spammed.'}
        onClick={() => pause.mutate(paused ? 0 : 60)}>
        {paused ? 'End maintenance' : 'Maintenance 1h'}
      </button>
      {pause.error && <span role="alert" className={styles.actionError}>{pause.error.message}</span>}
    </>
  )
}

const softwareLabels: Record<string, string> = {
  openssh: 'OpenSSH', nginx: 'nginx', apache: 'Apache', php: 'PHP', mysql: 'MySQL/MariaDB',
  postgresql: 'PostgreSQL', docker: 'Docker', openssl: 'OpenSSL', kernel: 'Linux kernel',
}

function ServerCveDetail({ server }: { server: ServerListItem }) {
  const software = parseJson<SoftwarePackage[]>(server.softwareJson, [])
  const exposures = parseJson<CveExposure[]>(server.cveExposuresJson, [])
  if (!server.softwareCheckedAt && exposures.length === 0) return null
  return (
    <div className={styles.detailBlock}>
      <h3 title="Installed software matched against the CISA list of vulnerabilities known to be exploited">CVE Watch — known-exploited vulnerabilities{server.cveCheckedAt && <span className={styles.detailMeta}>checked {timeAgo(server.cveCheckedAt)}</span>}</h3>
      {exposures.length === 0
        ? <p className={styles.detailOk}>No known-exploited matches in the installed software.</p>
        : <ul className={styles.cveList}>
            {exposures.map(e => (
              <li key={e.cveId} className={e.confidence === 'version' || e.ransomware ? styles.cveCrit : styles.cveWarn}>
                <span className={`pill ${e.confidence === 'version' || e.ransomware ? 'crit' : 'warn'}`}>{e.cveId}</span>
                <span className={styles.cveText}>
                  <b>{softwareLabels[e.package] ?? e.package} {e.version}</b> — {e.title}
                  <span className={styles.detailMeta}>
                    {e.confidence === 'version' ? 'Version mentioned in catalog' : 'Product-level match — check for security updates'}
                    {e.ransomware && ' · ransomware-linked'}
                  </span>
                </span>
                {e.incidentId && <Link className="btn" to={`/incidents/${e.incidentId}`}>Incident</Link>}
              </li>
            ))}
          </ul>}
      {software.length > 0 && <>
        <h3 className={styles.subHead} title="Key software versions the agent reported from this server">Installed software</h3>
        <div className={styles.chipRow}>
          {software.map(s => <span key={s.name} className="chip">{softwareLabels[s.name] ?? s.name} {s.version}</span>)}
        </div>
      </>}
    </div>
  )
}

function ServerContainersDetail({ server }: { server: ServerListItem }) {
  const containers = parseJson<ContainerRow[]>(server.containersJson, [])
  if (!server.containersCheckedAt || containers.length === 0) return null
  return (
    <div className={styles.detailBlock}>
      <h3 title="Docker containers found on this server">Docker containers</h3>
      <div className={styles.chipRow}>
        {containers.map(c => (
          <span key={c.name} className={`pill ${c.state === 'running' ? 'ok' : 'crit'}`} title={`${c.image} · restarts ${c.restarts}`}>
            {c.name} · {c.state}
          </span>
        ))}
      </div>
    </div>
  )
}

function buildSteps(server: ServerListItem | null): Step[] {
  if (!server) {
    return [
      { label: 'Waiting for agent to connect…', status: 'active' },
      { label: 'Detecting services', status: 'waiting' },
      { label: 'Waiting for heartbeat', status: 'waiting' },
    ]
  }
  const hasDetected = server.detected.length > 0
  return [
    { label: 'Agent connected', status: 'done' },
    {
      label: hasDetected
        ? `Services found: ${server.detected.join(', ')}`
        : server.guards.length ? 'No additional services found' : 'Detecting services…',
      status: server.guards.length ? 'done' : 'active',
    },
    {
      label: server.status === 'Online' ? 'Heartbeat received' : `Waiting for heartbeat · ${server.status}`,
      status: server.status === 'Online' ? 'done' : 'active',
    },
  ]
}

function LiveDetection({ serverId }: { serverId: string }) {
  const [server, setServer] = useState<ServerListItem | null>(null)
  const [done, setDone] = useState(false)
  const esRef = useRef<EventSource | null>(null)

  useEffect(() => {
    const es = new EventSource(`/api/servers/${serverId}/status-stream`)
    esRef.current = es
    es.onmessage = (e) => {
      try {
        const data = JSON.parse(e.data) as ServerListItem
        setServer(data)
        if (data.status === 'Online' && data.guards.length > 0) {
          setDone(true)
          es.close()
        }
      } catch { /* ignore */ }
    }
    es.onerror = () => { es.close() }
    return () => es.close()
  }, [serverId])

  const steps = buildSteps(server)

  return (
    <div className={styles.detection}>
      <div className={styles.detectionTitle}>
        {done ? '✅ Server is online' : '⏳ Setting up…'}
      </div>
      <ul className={styles.steps}>
        {steps.map((s, i) => (
          <li key={i} className={styles[s.status]}>
            <span className={styles.dot} />
            {s.label}
          </li>
        ))}
      </ul>
      {done && server && (
        <div className={styles.detectionResult}>
          <span className="pill ok">{server.status}</span>
          {server.detected.map((d) => <span key={d} className="chip">{d}</span>)}
          {server.guards.map((g) => <span key={g} className="chip guard">{g}</span>)}
        </div>
      )}
    </div>
  )
}

function ServerCard({ server: s, isLite, canAdmin, edition }: {
  server: ServerListItem; isLite: boolean; canAdmin: boolean; edition: Edition | undefined
}) {
  const [open, setOpen] = useState(false)
  const statusClass = s.status === 'Online' ? 'ok' : s.status === 'Offline' ? 'crit' : s.status === 'Degraded' ? 'warn' : ''
  return (
    <article className={styles.serverCard}>
      <div className={styles.cardMain}>
        <div className={styles.identity}>
          <div className={styles.nameRow}>
            <span className={`${styles.statusDot} ${styles[statusClass || 'idle']}`} aria-hidden="true" />
            <b className={styles.serverName}>{s.name}</b>
            <span className={`pill ${statusClass}`} title={s.status === 'Online' ? 'Agent is connected and reporting' : s.status === 'Offline' ? 'Agent has stopped reporting — check the server' : `Server status: ${s.status}`}>{s.status}</span>
          </div>
          <div className={styles.identityMeta}>
            <span className="mono">{s.publicIp ?? 'No public IP'}</span>
            {s.guards.length > 0 && <span title="Protections active for this server">Protections: {s.guards.join(', ')}</span>}
          </div>
        </div>
        <div className={styles.resources}><ServerUsageBars serverId={s.id} /></div>
        <HealthPills server={s} />
        <div className={styles.lastSeen}>
          <span className={styles.colLabel} title="When the agent last reported to Kella">Last seen</span>
          <span>{timeAgo(s.lastSeenAt)}</span>
          <span className={styles.detailMeta} title="Heartbeat = the agent's regular 'I am alive' signal">Heartbeat {s.lastHeartbeatAt ? timeAgo(s.lastHeartbeatAt) : 'pending'}</span>
        </div>
        <div className={styles.cardActions}>
          <MaintenanceButton server={s} />
          <Link className="btn" title="Attacks, downtime and other incidents recorded for this server" to={`/incidents?serverId=${encodeURIComponent(s.id)}`}>Incidents</Link>
          <button className="btn" aria-expanded={open} title="Services, CVE matches, containers, capabilities and diagnostics for this server" onClick={() => setOpen(!open)}>{open ? 'Hide details' : 'Details'}</button>
        </div>
      </div>
      {open && (
        <div className={styles.cardDetails}>
          <div className={styles.detailGrid}>
            <div className={styles.detailBlock}>
              <h3 title="Services the agent found running on this server">Detected services</h3>
              {s.detected.length
                ? <div className={styles.chipRow}>{s.detected.map(d => <span key={d} className="chip">{d}</span>)}</div>
                : <p className={styles.detailMeta}>No services detected yet.</p>}
              {s.guards.length > 0 && <>
                <h3 className={styles.subHead} title="Protections Kella can switch on for this server based on what it detected">Protections available</h3>
                <div className={styles.chipRow}>{s.guards.map(g => <span key={g} className="chip guard">{g}</span>)}</div>
              </>}
            </div>
            <ServerCveDetail server={s} />
            <ServerContainersDetail server={s} />
            {s.capabilities && Object.keys(s.capabilities).length > 0 && (
              <div className={styles.detailBlock}>
                <h3 title="What the agent verified it can actually do on this server">Verified capabilities</h3>
                <ul className={styles.capList}>
                  {Object.entries(s.capabilities).sort(([a], [b]) => a.localeCompare(b)).map(([name, status]) => (
                    <li key={name}><span className="mono">{name}</span><span>{name.startsWith('version.') ? status : status.replaceAll('-', ' ')}</span></li>
                  ))}
                </ul>
              </div>
            )}
          </div>
          <div className={styles.detailTools}>
            <ServerMetrics serverId={s.id} />
            <ServerFileChanges serverId={s.id} />
            {!isLite && s.capabilities?.['platform.windows'] === 'available' && <WindowsActivity serverId={s.id} />}
            {canAdmin && <ServerDiagnostics server={s} edition={edition} />}
          </div>
        </div>
      )}
    </article>
  )
}


function AllowlistManager({ canAdmin }: { canAdmin: boolean }) {
  const qc = useQueryClient()
  const query = useQuery({ queryKey: ['ipAllowlist'], queryFn: api.ipAllowlist, enabled: canAdmin })
  const [entry, setEntry] = useState('')
  const save = useMutation({
    mutationFn: api.saveIpAllowlist,
    onSuccess: async () => {
      setEntry('')
      await qc.invalidateQueries({ queryKey: ['ipAllowlist'] })
      await qc.invalidateQueries({ queryKey: ['enrollmentContext'] })
    },
  })
  if (!canAdmin) return null
  const entries = query.data?.entries ?? []
  return (
    <section className="panel" aria-labelledby="allowlist-title">
      <div className="panel-head">
        <div>
          <h2 id="allowlist-title">Never-block allowlist</h2>
          <div className="cap">Your office, home and admin IP addresses or CIDR ranges. Kella will alert on failed logins from these addresses, but will never auto-block them.</div>
        </div>
      </div>
      {query.isPending && <p role="status">Loading allowlist…</p>}
      {query.error && <p role="alert">{query.error.message}</p>}
      {query.data && <>
        <div className={styles.allowlistChips}>
          {entries.length === 0 && <span className={styles.detailMeta}>No protected addresses yet. Add your current IP before enabling auto-block.</span>}
          {entries.map(item => (
            <span className={styles.allowlistChip} key={item}>
              <span className="mono">{item}</span>
              <button type="button" aria-label={`Remove ${item} from allowlist`} disabled={save.isPending}
                onClick={() => save.mutate(entries.filter(existing => existing !== item))}>×</button>
            </span>
          ))}
        </div>
        <form className={styles.allowlistForm} onSubmit={event => {
          event.preventDefault()
          const value = entry.trim()
          if (value) save.mutate([...entries, value])
        }}>
          <label>Add IP or CIDR
            <input value={entry} onChange={event => setEntry(event.target.value)} placeholder="203.0.113.10 or 203.0.113.0/24" />
          </label>
          <button className="btn primary" disabled={!entry.trim() || save.isPending}>Add to allowlist</button>
        </form>
        {save.error && <p role="alert">{save.error.message}</p>}
        {save.isSuccess && <p role="status">Allowlist saved and audited.</p>}
      </>}
    </section>
  )
}

export function Servers() {
  const [params] = useSearchParams()
  const selected = params.get('serverId')
  const servers = useQuery({ queryKey: ['servers'], queryFn: api.servers, refetchInterval: 5_000 })
  const visibleServers = servers.data?.filter(server => !selected || server.id === selected)
  const session = useQuery({ queryKey: ['me'], queryFn: api.me })
  const edition = useQuery({ queryKey: ['edition'], queryFn: api.edition, retry: false, staleTime: 300_000 })
  const isLite = edition.data?.edition === 'lite'
  const canRespond = ['Owner', 'Admin', 'Responder'].includes(session.data?.role ?? '')
  const [key, setKey] = useState<EnrollmentKey | null>(null)
  const [platform, setPlatform] = useState('linux')
  const [copied, setCopied] = useState(false)
  const [protectCurrentIp, setProtectCurrentIp] = useState(true)
  const [allowlistDraft, setAllowlistDraft] = useState<string | null>(null)
  const enrollmentContext = useQuery({ queryKey: ['enrollmentContext'], queryFn: api.enrollmentContext, enabled: canRespond })
  const currentIp = enrollmentContext.data?.currentIp ?? ''
  const enrollmentAllowlist = allowlistDraft ?? currentIp
  const enrollment = useQuery({ queryKey: ['enrollmentServer', key?.id], queryFn: () => api.enrollmentServer(key!.id), enabled: !!key, refetchInterval: 2_000 })
  const watchId = enrollment.data?.id
  const installValue = platform === 'windows' ? key?.key : key?.installCommand
  const create = useMutation({
    mutationFn: () => api.createEnrollmentKey(protectCurrentIp && enrollmentAllowlist.trim() ? [enrollmentAllowlist.trim()] : []),
    onSuccess: (k) => { setKey(k); setCopied(false) },
  })

  return (
    <div className="page">
      <div>
        <h1>Servers</h1>
        <div className="sub">{isLite ? 'Install the Linux agent to report services and server health.' : 'Install the Linux or Windows agent to report services and server health.'}</div>
      </div>

      <section className="panel">
        <div className="panel-head">
          <h2>Add a server</h2>
          {!isLite && <label>Platform <select value={platform} onChange={event => { setPlatform(event.target.value); setCopied(false) }}>
            <option value="linux">Linux</option>
            <option value="windows">Windows</option>
          </select></label>}
          <button className="btn primary" onClick={() => create.mutate()} disabled={!canRespond || create.isPending}>
            {create.isPending ? 'Creating…' : platform === 'windows' ? 'Create enrollment key' : 'Create install command'}
          </button>
        </div>
        <div className={styles.enrollmentSafety}>
          <label className={styles.safetyCheck}>
            <input type="checkbox" checked={protectCurrentIp} onChange={event => setProtectCurrentIp(event.target.checked)} />
            <span><b>Add my current IP to the never-block allowlist</b><br />
            <span className="cap">Recommended. This prevents auto-block from locking you out if you mistype your SSH password. Failed logins still alert.</span></span>
          </label>
          <label className={styles.safetyIp}>Your current IP or CIDR
            <input value={enrollmentAllowlist} disabled={!protectCurrentIp}
              onChange={event => setAllowlistDraft(event.target.value)}
              placeholder={enrollmentContext.isPending ? 'Detecting your IP…' : '203.0.113.10'} />
          </label>
          {enrollmentContext.data?.allowlist.length ? <div className="cap">Already protected: {enrollmentContext.data.allowlist.join(', ')}</div> : null}
          {session.data?.role === 'Responder' && protectCurrentIp && <div className="cap">An Owner or Admin must approve adding a new allowlist address.</div>}
        </div>
        {create.error && <div className="error">Could not create a key: {create.error.message}</div>}
        {enrollment.error && <div className="error">Could not check enrollment: {enrollment.error.message}</div>}
        {key ? (
          <div className={styles.installBlock}>
            <p className="cap">Run this one command on your server (Debian 11/12/13, Ubuntu 20.04/22.04/24.04, AlmaLinux/Rocky/RHEL/Oracle/CloudLinux 8/9/10, CentOS Stream 9/10, Fedora 40/41/42, Amazon Linux 2023, openSUSE Leap 15.6/16 and Raspberry Pi OS (arm64)). It downloads the signed agent, verifies it, enrolls the server and starts the service.</p>
            <div className={styles.installCmd}>
              <code className="mono">{installValue}</code>
              <button className="btn" onClick={() => { if (installValue) void navigator.clipboard.writeText(installValue).then(() => setCopied(true)) }}>
                {copied ? 'Copied' : 'Copy'}
              </button>
            </div>
            {platform === 'windows' && <p>Set <code>enrollmentKey</code> in <code>agent.yaml</code>, then run <code>install-windows.ps1</code> on the host.</p>}
            <div className="cap">Expires {new Date(key.expiresAt).toLocaleString()} · one use only</div>
            {watchId ? (
              <LiveDetection serverId={watchId} />
            ) : (
              <div className="cap" style={{ marginTop: 12 }}>Waiting for the agent to connect…</div>
            )}
          </div>
        ) : (
          <div className="cap">The enrollment key works once and expires in 24 hours.</div>
        )}
      </section>

      <AllowlistManager canAdmin={session.data?.role === 'Owner' || session.data?.role === 'Admin'} />

      <section className="panel">
        <div className="panel-head"><h2>{selected ? 'Affected server' : 'All servers'}</h2>
          {selected && <Link to="/servers">View all servers</Link>}</div>
        {servers.error && <div className="error">Could not load servers: {servers.error.message}</div>}
        {visibleServers?.length === 0 && <div className="empty">{selected ? 'This server is unavailable.' : 'No servers yet.'}</div>}
        {!!visibleServers?.length && (
          <>
            <div className={styles.legend} aria-label="Status colour legend">
              <span><i className={`${styles.legendDot} ${styles.ok}`} /> Healthy</span>
              <span><i className={`${styles.legendDot} ${styles.warn}`} /> Needs attention</span>
              <span><i className={`${styles.legendDot} ${styles.crit}`} /> Action required</span>
              <span className={styles.legendHint}>Hover any label to see what it means</span>
              <span className={styles.legendCount}>
                {visibleServers.filter(s => s.status === 'Online').length}/{visibleServers.length} online
              </span>
            </div>
            <div className={styles.columnHead} aria-hidden="true">
              <span>Server</span><span title="CPU, RAM and disk usage with 24-hour trend">Resources</span>
              <span>Health</span><span>Last seen</span><span className={styles.columnHeadActions}>Actions</span>
            </div>
            <div className={styles.serverList}>
              {visibleServers.map(s => (
                <ServerCard key={s.id} server={s} isLite={isLite}
                  canAdmin={session.data?.role === 'Owner' || session.data?.role === 'Admin'}
                  edition={edition.data?.edition} />
              ))}
            </div>
          </>
        )}
      </section>
    </div>
  )
}
