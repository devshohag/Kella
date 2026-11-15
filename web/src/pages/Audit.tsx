import { useQuery } from '@tanstack/react-query'
import { useState } from 'react'
import { Link, useSearchParams } from 'react-router-dom'
import { api } from '../api'

export function Audit() {
  const [params] = useSearchParams()
  const incidentId = params.get('incidentId') ?? undefined
  return <AuditEntries key={incidentId ?? ''} incidentId={incidentId} />
}

function AuditEntries({ incidentId }: { incidentId?: string }) {
  const [offset, setOffset] = useState(0)
  const audit = useQuery({ queryKey: ['audit', offset, incidentId], queryFn: () => api.audit(offset, incidentId), retry: false })
  const processing = useQuery({ queryKey: ['processing'], queryFn: api.processing, refetchInterval: 15_000 })

  return (
    <section>
      <h1>Audit log</h1>
      {incidentId && <Link to="/settings/audit">View full audit log</Link>}
      <h2>Event processing</h2>
      {processing.isPending && <p role="status">Loading processing status…</p>}
      {processing.isError && <p role="alert">Could not load processing status.</p>}
      {processing.data && (
        <dl>
          <dt>Awaiting publication</dt><dd>{processing.data.unpublished}</dd>
          <dt>Awaiting processing</dt><dd>{processing.data.awaitingProcessing}</dd>
          <dt>Oldest pending event</dt><dd>{processing.data.oldestPendingSeconds} seconds</dd>
        </dl>
      )}
      {audit.isPending && <p role="status">Loading audit log…</p>}
      {audit.isError && <p role="alert">{audit.error.message}</p>}
      {audit.data && (
        <>
          {audit.data.entries.length === 0 ? <p>No audit entries.</p> : (
            <table>
              <thead><tr><th>Time</th><th>Actor</th><th>Action</th><th>Target</th></tr></thead>
              <tbody>
                {audit.data.entries.map((entry) => (
                  <tr key={entry.id}>
                    <td>{new Date(entry.ts).toLocaleString()}</td>
                    <td>{entry.actorType} {entry.actorId}</td>
                    <td>{entry.verb}</td>
                    <td>{entry.target}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
          <button disabled={offset === 0} onClick={() => setOffset(offset - 50)}>Previous</button>
          <button disabled={!audit.data.hasMore} onClick={() => setOffset(offset + 50)}>Next</button>
        </>
      )}
    </section>
  )
}
