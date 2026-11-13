import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useState, type FormEvent } from 'react'
import { api, type Asset } from '../api'
import styles from './Management.module.css'

export function AssetOwnership({ canEdit }: { canEdit: boolean }) {
  const qc = useQueryClient()
  const workspaces = useQuery({ queryKey: ['workspaces'], queryFn: api.workspaces })
  const assets = useQuery({ queryKey: ['assets'], queryFn: api.assets })
  const tenants = useQuery({ queryKey: ['tenants'], queryFn: api.tenants })
  const servers = useQuery({ queryKey: ['servers'], queryFn: api.servers })
  const [editing, setEditing] = useState<Asset | null>(null)
  const create = useMutation({
    mutationFn: api.createWorkspace,
    onSuccess: () => qc.invalidateQueries({ queryKey: ['workspaces'] }),
  })
  const save = useMutation({
    mutationFn: api.saveAsset,
    onSuccess: async () => {
      setEditing(null)
      await Promise.all([
        qc.invalidateQueries({ queryKey: ['assets'] }),
        qc.invalidateQueries({ queryKey: ['tenant'] }),
      ])
    },
  })

  function createWorkspace(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    const form = event.currentTarget
    create.mutate(String(new FormData(form).get('name')), { onSuccess: () => form.reset() })
  }

  function saveAsset(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    const form = event.currentTarget
    const data = new FormData(form)
    save.mutate({ id: editing?.id, input: {
      identifier: String(data.get('identifier')),
      kind: String(data.get('kind')),
      serverId: String(data.get('server')),
      tenantId: String(data.get('tenant')) || null,
      workspaceId: String(data.get('workspace')) || null,
    } }, { onSuccess: () => form.reset() })
  }

  const loadError = workspaces.error ?? assets.error ?? tenants.error ?? servers.error
  const loading = workspaces.isPending || assets.isPending || tenants.isPending || servers.isPending
  const mappingReady = !loading && !loadError && !!servers.data?.length

  return <section className="panel">
    <h2>Workspaces and asset ownership</h2>
    {loadError && <p className="error" role="alert">{loadError.message}</p>}
    {loading && <p className="cap">Loading ownership mappings…</p>}
    <p className="cap">{workspaces.data?.map(workspace => workspace.name).join(', ') || 'No workspaces yet.'}</p>
    {canEdit && <form className={styles.form} onSubmit={createWorkspace}>
      <label>Workspace name<input name="name" required maxLength={200} /></label>
      <button className="btn" disabled={create.isPending}>Add workspace</button>
    </form>}
    {create.error && <p className="error" role="alert">{create.error.message}</p>}
    {assets.data?.length === 0 && <p className="empty">No assets mapped yet.</p>}
    {assets.data?.length === 200 && <p className="cap">Showing the first 200 assets.</p>}
    <div className={styles.scroll}><table>
      <thead><tr><th>Asset</th><th>Owner</th><th>Workspace</th><th>Server</th>{canEdit && <th>Action</th>}</tr></thead>
      <tbody>{assets.data?.map(asset => <tr key={asset.id}>
        <td>{asset.identifier}</td>
        <td>{asset.tenantId ? tenants.data?.find(tenant => tenant.id === asset.tenantId)?.name ?? asset.tenantId : 'Organization'}</td>
        <td>{asset.workspaceId ? workspaces.data?.find(workspace => workspace.id === asset.workspaceId)?.name ?? asset.workspaceId : '—'}</td>
        <td>{servers.data?.find(server => server.id === asset.serverId)?.name ?? asset.serverId ?? '—'}</td>
        {canEdit && <td><button className={styles.choice} disabled={save.isPending} onClick={() => { save.reset(); setEditing(asset) }}>Edit mapping</button></td>}
      </tr>)}</tbody>
    </table></div>
    {canEdit && !loading && !loadError && !servers.data?.length && <p className="cap">Enroll a server to map an asset.</p>}
    {canEdit && mappingReady && <form key={editing?.id ?? 'new'} className={styles.form} onSubmit={saveAsset}>
      <label>Identifier<input name="identifier" required maxLength={1024} defaultValue={editing?.identifier} /></label>
      <label>Kind<select name="kind" defaultValue={editing?.kind}>{['Domain', 'Mailbox', 'Site', 'SipTrunk', 'Database', 'Container'].map(kind => <option key={kind}>{kind}</option>)}</select></label>
      <label>Server<select name="server" required defaultValue={editing?.serverId ?? ''}>
        <option value="">Choose a server</option>
        {servers.data?.map(server => <option key={server.id} value={server.id}>{server.name}</option>)}
      </select></label>
      <label>Owner<select name="tenant" defaultValue={editing?.tenantId ?? ''}>
        <option value="">Organization</option>
        {tenants.data?.map(tenant => <option key={tenant.id} value={tenant.id}>{tenant.name}</option>)}
        {editing?.tenantId && !tenants.data?.some(tenant => tenant.id === editing.tenantId) && <option value={editing.tenantId}>{editing.tenantId}</option>}
      </select></label>
      <label>Workspace<select name="workspace" defaultValue={editing?.workspaceId ?? ''}>
        <option value="">No workspace</option>
        {workspaces.data?.map(workspace => <option key={workspace.id} value={workspace.id}>{workspace.name}</option>)}
        {editing?.workspaceId && !workspaces.data?.some(workspace => workspace.id === editing.workspaceId) && <option value={editing.workspaceId}>{editing.workspaceId}</option>}
      </select></label>
      <button className="btn primary" disabled={save.isPending}>{editing ? 'Save mapping' : 'Map asset'}</button>
      {editing && <button type="button" className="btn" disabled={save.isPending} onClick={() => { save.reset(); setEditing(null) }}>Cancel</button>}
    </form>}
    {save.error && <p className="error" role="alert">{save.error.message}</p>}
  </section>
}
