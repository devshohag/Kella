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

function ServerHealth({ server }: { server: ServerListItem }) {
  const queryClient = useQueryClient()
  const pause = useMutation({
    mutationFn: (minutes: number) => api.pauseServer(server.id, minutes),
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ['servers'] }),
  })
  let containers: ContainerRow[] = []
  try { containers = JSON.parse(server.containersJson ?? '[]') as ContainerRow[] } catch { containers = [] }
  const [now] = useState(() => Date.now())
  const paused = server.pausedUntil && new Date(server.pausedUntil).getTime() > now
  return (
    <div style={{ marginTop: 8 }}>
      {server.servicesCheckedAt && (
        <div className="cap">
          Services: {server.failedServices?.length
            ? <span className="pill crit">failed: {server.failedServices.join(', ')}</span>
            : <span className="pill ok">no failed services</span>}
        </div>
      )}
      <ServerCveWatch server={server} />
      {server.containersCheckedAt && containers.length > 0 && (
        <div className="cap" style={{ marginTop: 4 }}>
          Containers: {containers.map(c => (
            <span key={c.name} className={`pill ${c.state === 'running' ? 'ok' : 'crit'}`}
              title={`${c.image} · restarts ${c.restarts}`} style={{ marginRight: 4 }}>
              {c.name} · {c.state}
            </span>
          ))}
        </div>
      )}
      <div style={{ marginTop: 6 }}>
        {paused
          ? <><span className="pill warn">maintenance until {new Date(server.pausedUntil!).toLocaleString()}</span>{' '}
            <button className="btn" disabled={pause.isPending} onClick={() => pause.mutate(0)}>End maintenance</button></>
          : <button className="btn" disabled={pause.isPending} onClick={() => pause.mutate(60)}>Maintenance 1h</button>}
        {pause.error && <p role="alert">{pause.error.message}</p>}
      </div>
    </div>
  )
}

const softwareLabels: Record<string, string> = {
  openssh: 'OpenSSH', nginx: 'nginx', apache: 'Apache', php: 'PHP', mysql: 'MySQL/MariaDB',
  postgresql: 'PostgreSQL', docker: 'Docker', openssl: 'OpenSSL', kernel: 'Linux kernel',
}

function ServerCveWatch({ server }: { server: ServerListItem }) {
  let software: SoftwarePackage[] = []
  let exposures: CveExposure[] = []
  try { software = JSON.parse(server.softwareJson ?? '[]') as SoftwarePackage[] } catch { software = [] }
  try { exposures = JSON.parse(server.cveExposuresJson ?? '[]') as CveExposure[] } catch { exposures = [] }
  if (!server.softwareCheckedAt && exposures.length === 0) return null
  return (
    <div className="cap" style={{ marginTop: 4 }}>
      <div>
        CVE Watch:{' '}
        {exposures.length === 0
          ? <span className="pill ok">no known-exploited matches</span>
          : <span className="pill crit">{exposures.length} known-exploited match{exposures.length > 1 ? 'es' : ''}</span>}
        {server.cveCheckedAt && <span> · checked {timeAgo(server.cveCheckedAt)}</span>}
      </div>
      {exposures.map(e => (
        <div key={e.cveId} style={{ marginTop: 4 }}>
          <span className={`pill ${e.confidence === 'version' || e.ransomware ? 'crit' : 'warn'}`}>{e.cveId}</span>{' '}
          {softwareLabels[e.package] ?? e.package} {e.version} — {e.title}
          <span> · {e.confidence === 'version' ? 'version mentioned in catalog' : 'product-level match, check for security updates'}</span>
          {e.ransomware && <span> · ransomware-linked</span>}
          {e.incidentId && <> · <Link to={`/incidents/${e.incidentId}`}>incident</Link></>}
        </div>
      ))}
      {software.length > 0 && (
        <div style={{ marginTop: 4 }}>
          Software: {software.map(s => `${softwareLabels[s.name] ?? s.name} ${s.version}`).join(' · ')}
        </div>
      )}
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
  const enrollment = useQuery({ queryKey: ['enrollmentServer', key?.id], queryFn: () => api.enrollmentServer(key!.id), enabled: !!key, refetchInterval: 2_000 })
  const watchId = enrollment.data?.id
  const installValue = platform === 'windows' ? key?.key : key?.installCommand
  const create = useMutation({
    mutationFn: api.createEnrollmentKey,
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

      <section className="panel">
        <div className="panel-head"><h2>{selected ? 'Affected server' : 'All servers'}</h2>
          {selected && <Link to="/servers">View all servers</Link>}</div>
        {servers.error && <div className="error">Could not load servers: {servers.error.message}</div>}
        {visibleServers?.length === 0 && <div className="empty">{selected ? 'This server is unavailable.' : 'No servers yet.'}</div>}
        {!!visibleServers?.length && (
          <div className="table-wrap"><table>
            <thead><tr><th>Server</th><th>Detected</th><th>Guard candidates</th><th>Status</th><th>Last seen</th></tr></thead>
            <tbody>
              {visibleServers.map((s) => (
                <tr key={s.id}>
                  <td><b style={{ fontWeight: 500 }}>{s.name}</b><div className="cap mono">{s.publicIp ?? '—'}</div>
                    <ServerUsageBars serverId={s.id} /><ServerMetrics serverId={s.id} /><ServerFileChanges serverId={s.id} />
                    {!isLite && s.capabilities?.['platform.windows'] === 'available' && <WindowsActivity serverId={s.id} />}
                    <ServerHealth server={s} />
                    {s.capabilities?.['executor.nft'] === 'unavailable-monitor-only' && <div><span className="pill warn">Monitor-only: auto-block unavailable (no nftables)</span></div>}
                    {(s.capabilities?.['executor.nft'] === 'needs-configuration' || s.capabilities?.['executor.nft'] === 'permission-denied') && <div><span className="pill crit">Auto-block NOT active ({s.capabilities['executor.nft'].replaceAll('-', ' ')}) — check agent config</span></div>}
                    <Link to={`/incidents?serverId=${encodeURIComponent(s.id)}`}>View incidents</Link></td>
                  <td>{s.detected.map((d) => <span key={d} className="chip">{d}</span>)}
                    {s.capabilities && Object.keys(s.capabilities).length > 0 && <details>
                      <summary>Verified capabilities</summary>
                      <ul>{Object.entries(s.capabilities).sort(([a], [b]) => a.localeCompare(b)).map(([name, status]) =>
                        <li key={name}>{name} · {name.startsWith('version.') ? status : status.replaceAll('-', ' ')}</li>)}</ul>
                    </details>}
                    {(session.data?.role === 'Owner' || session.data?.role === 'Admin') && <ServerDiagnostics server={s} edition={edition.data?.edition} />}
                  </td>
                  <td>{s.guards.map((g) => <span key={g} className="chip guard">{g}</span>)}</td>
                  <td><span className={`pill ${s.status === 'Online' ? 'ok' : s.status === 'Offline' ? 'crit' : s.status === 'Degraded' ? 'warn' : ''}`}>{s.status}</span></td>
                  <td className="cap">{timeAgo(s.lastSeenAt)}<br />Heartbeat {s.lastHeartbeatAt ? timeAgo(s.lastHeartbeatAt) : 'pending'}</td>
                </tr>
              ))}
            </tbody>
          </table></div>
        )}
      </section>
    </div>
  )
}
