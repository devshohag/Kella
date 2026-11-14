import { useMutation, useQuery } from '@tanstack/react-query'
import { useEffect, useRef, useState } from 'react'
import { Link } from 'react-router-dom'
import { api, timeAgo, type EnrollmentKey, type ServerListItem } from '../api'
import { ServerMetrics } from './ServerMetrics'
import { ServerFileChanges } from './ServerFileChanges'
import styles from './Servers.module.css'

type Step = { label: string; status: 'waiting' | 'done' | 'active' }

function ServerDiagnostics({ server }: { server: ServerListItem }) {
  const [name, setName] = useState('proc')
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
      <option value="proc">Host uptime source</option>
      <option value="auth-log">Authentication log</option>
      <option value="mail-log">Mail log</option>
    </select></label>
    <button className="btn" disabled={server.status !== 'Online' || run.isPending || (!!run.data && (!result.data || result.data.status === 'Queued') && !result.isError)}
      onClick={() => run.mutate()}>Run check</button>
    {run.error && <p role="alert">{run.error.message}</p>}
    {result.error && <p role="alert">{result.error.message}</p>}
    {run.data && <p role="status">{result.data?.status ?? 'Queued'}{result.data?.output && ` · ${result.data.output}`}</p>}
  </details>
}

function buildSteps(server: ServerListItem | null): Step[] {
  if (!server) {
    return [
      { label: 'Waiting for agent to connect…', status: 'active' },
      { label: 'Detecting services', status: 'waiting' },
      { label: 'Turning on guards', status: 'waiting' },
    ]
  }
  const online = server.status === 'Online'
  const hasDetected = server.detected.length > 0
  return [
    { label: 'Agent connected', status: 'done' },
    {
      label: hasDetected
        ? `Services found: ${server.detected.join(', ')}`
        : server.guards.length ? 'No additional services found' : 'Detecting services…',
      status: online && server.guards.length ? 'done' : online ? 'active' : 'waiting',
    },
    {
      label:
        server.guards.length > 0
          ? `Guards on: ${server.guards.join(', ')}`
          : 'Turning on guards…',
      status: online && server.guards.length > 0 ? 'done' : online ? 'active' : 'waiting',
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
  const servers = useQuery({ queryKey: ['servers'], queryFn: api.servers, refetchInterval: 5_000 })
  const session = useQuery({ queryKey: ['me'], queryFn: api.me })
  const canRespond = ['Owner', 'Admin', 'Responder'].includes(session.data?.role ?? '')
  const [key, setKey] = useState<EnrollmentKey | null>(null)
  const [copied, setCopied] = useState(false)
  const enrollment = useQuery({ queryKey: ['enrollmentServer', key?.id], queryFn: () => api.enrollmentServer(key!.id), enabled: !!key, refetchInterval: 2_000 })
  const watchId = enrollment.data?.id
  const create = useMutation({
    mutationFn: api.createEnrollmentKey,
    onSuccess: (k) => { setKey(k); setCopied(false) },
  })

  return (
    <div className="page">
      <div>
        <h1>Servers</h1>
        <div className="sub">Run one command on a Linux server. Kella finds what is running and turns on the right protection.</div>
      </div>

      <section className="panel">
        <div className="panel-head">
          <h2>Add a server</h2>
          <button className="btn primary" onClick={() => create.mutate()} disabled={!canRespond || create.isPending}>
            {create.isPending ? 'Creating…' : 'Create install command'}
          </button>
        </div>
        {create.error && <div className="error">Could not create a key: {create.error.message}</div>}
        {enrollment.error && <div className="error">Could not check enrollment: {enrollment.error.message}</div>}
        {key ? (
          <div className={styles.installBlock}>
            <div className={styles.installCmd}>
              <code className="mono">{key.installCommand}</code>
              <button className="btn" onClick={() => { navigator.clipboard.writeText(key.installCommand); setCopied(true) }}>
                {copied ? 'Copied' : 'Copy'}
              </button>
            </div>
            <div className="cap">Expires {new Date(key.expiresAt).toLocaleString()} · one use only</div>
            {watchId ? (
              <LiveDetection serverId={watchId} />
            ) : (
              <div className="cap" style={{ marginTop: 12 }}>Waiting for the agent to connect…</div>
            )}
          </div>
        ) : (
          <div className="cap">The command works once and expires in 24 hours.</div>
        )}
      </section>

      <section className="panel">
        <div className="panel-head"><h2>All servers</h2><span className="cap">Services detected automatically at install</span></div>
        {servers.error && <div className="error">Could not load servers: {servers.error.message}</div>}
        {servers.data?.length === 0 && <div className="empty">No servers yet. Create an install command above to add your first one.</div>}
        {!!servers.data?.length && (
          <table>
            <thead><tr><th>Server</th><th>Detected</th><th>Guards on</th><th>Status</th><th>Last seen</th></tr></thead>
            <tbody>
              {servers.data.map((s) => (
                <tr key={s.id}>
                  <td><b style={{ fontWeight: 500 }}>{s.name}</b><div className="cap mono">{s.publicIp ?? '—'}</div>
                    <ServerMetrics serverId={s.id} /><ServerFileChanges serverId={s.id} />
                    <Link to={`/incidents?serverId=${encodeURIComponent(s.id)}`}>View incidents</Link></td>
                  <td>{s.detected.map((d) => <span key={d} className="chip">{d}</span>)}
                    {s.capabilities && Object.keys(s.capabilities).length > 0 && <details>
                      <summary>Verified capabilities</summary>
                      <ul>{Object.entries(s.capabilities).sort(([a], [b]) => a.localeCompare(b)).map(([name, status]) =>
                        <li key={name}>{name} · {name.startsWith('version.') ? status : status.replaceAll('-', ' ')}</li>)}</ul>
                    </details>}
                    {(session.data?.role === 'Owner' || session.data?.role === 'Admin') && <ServerDiagnostics server={s} />}
                  </td>
                  <td>{s.guards.map((g) => <span key={g} className="chip guard">{g}</span>)}</td>
                  <td><span className={`pill ${s.status === 'Online' ? 'ok' : s.status === 'Offline' ? 'crit' : s.status === 'Degraded' ? 'warn' : ''}`}>{s.status}</span></td>
                  <td className="cap">{timeAgo(s.lastSeenAt)}<br />Heartbeat {s.lastHeartbeatAt ? timeAgo(s.lastHeartbeatAt) : 'pending'}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </section>
    </div>
  )
}
