import { useQuery } from '@tanstack/react-query'
import { useState } from 'react'
import { api } from '../api'
import styles from './Servers.module.css'

const labels = {
  created: 'Created',
  modified: 'Modified',
  deleted: 'Deleted',
  permissions: 'Permissions changed',
}

export function ServerFileChanges({ serverId }: { serverId: string }) {
  const [open, setOpen] = useState(false)
  const changes = useQuery({
    queryKey: ['server-file-changes', serverId],
    queryFn: () => api.serverFileChanges(serverId),
    enabled: open,
    refetchInterval: open ? 60_000 : false,
  })
  return <details onToggle={event => setOpen(event.currentTarget.open)}>
    <summary>File changes</summary>
    {open && changes.isPending && <p role="status">Loading file changes…</p>}
    {open && changes.isError && <p role="alert">Could not load file changes. <button className="btn" onClick={() => changes.refetch()}>Retry</button></p>}
    {open && changes.data?.length === 0 && <p className="cap">No file changes reported in the past 7 days.</p>}
    {open && !!changes.data?.length && <ul className={styles.fileChanges}>
      {changes.data.map(change => <li key={change.id}>
        <code>{change.path}</code>
        <div>{labels[change.change]} · <time dateTime={change.ts}>{new Date(change.ts).toLocaleString()}</time></div>
        {change.change === 'permissions' && change.previousMode && change.mode &&
          <div className="cap mono">{change.previousMode} → {change.mode}</div>}
      </li>)}
    </ul>}
  </details>
}
