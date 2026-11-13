import { useQuery } from '@tanstack/react-query'
import { useState } from 'react'
import { api } from '../api'

export function Audit() {
  const [offset, setOffset] = useState(0)
  const audit = useQuery({ queryKey: ['audit', offset], queryFn: () => api.audit(offset), retry: false })

  return (
    <section>
      <h1>Audit log</h1>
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
