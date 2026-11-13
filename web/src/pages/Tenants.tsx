import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useState, type FormEvent } from 'react'
import { api } from '../api'
import { AssetOwnership } from './AssetOwnership'
import styles from './Management.module.css'

export function Tenants() {
  const qc = useQueryClient()
  const tenants = useQuery({ queryKey: ['tenants'], queryFn: api.tenants })
  const servers = useQuery({ queryKey: ['servers'], queryFn: api.servers })
  const me = useQuery({ queryKey: ['me'], queryFn: api.me })
  const canEdit = me.data?.role === 'Owner' || me.data?.role === 'Admin'
  const [selected, setSelected] = useState('')
  const detail = useQuery({ queryKey: ['tenant', selected], queryFn: () => api.tenant(selected), enabled: !!selected })
  const create = useMutation({ mutationFn: api.createTenant, onSuccess: (tenant) => { setSelected(tenant.id); void qc.invalidateQueries({ queryKey: ['tenants'] }) } })
  const add = useMutation({ mutationFn: api.addAsset, onSuccess: async () => {
    await Promise.all([qc.invalidateQueries({ queryKey: ['tenant', selected] }), qc.invalidateQueries({ queryKey: ['assets'] })])
  } })
  function createTenant(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    const data = new FormData(event.currentTarget)
    create.mutate({ name: String(data.get('name')), contactEmail: String(data.get('email')) })
  }
  function addAsset(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    const data = new FormData(event.currentTarget)
    add.mutate({ tenantId: selected, serverId: String(data.get('server')), kind: String(data.get('kind')), identifier: String(data.get('identifier')) })
  }
  return <div className="page">
    <div><h1>Tenants</h1><p className="sub">Connect each customer’s assets to their server so incidents show who is affected.</p></div>
    {canEdit && <section className="panel"><h2>Add a tenant</h2><form className={styles.form} onSubmit={createTenant}>
      <label>Name<input name="name" required maxLength={200} /></label><label>Contact email<input name="email" type="email" /></label>
      <button className="btn primary" disabled={create.isPending}>Add tenant</button>
    </form>{create.error && <p className="error">{create.error.message}</p>}</section>}
    <section className="panel"><h2>Customers</h2>
      {tenants.isPending && <p className="cap">Loading tenants…</p>}{tenants.error && <p className="error">{tenants.error.message}</p>}
      {tenants.data?.length === 0 && <p className="empty">No tenants yet.</p>}
      <table><thead><tr><th>Name</th><th>Contact</th><th>Plan</th><th>Status</th></tr></thead><tbody>{tenants.data?.map(t => <tr key={t.id}><td><button className={styles.choice} onClick={() => setSelected(t.id)}>{t.name}</button></td><td>{t.contactEmail || '—'}</td><td>{t.plan}</td><td>{t.status}</td></tr>)}</tbody></table>
      {tenants.data?.length === 200 && <p className="cap">Showing the first 200 tenants.</p>}
    </section>
    {selected && <section className="panel"><h2>{detail.data?.tenant.name ?? 'Tenant'} assets</h2>
      {detail.error && <p className="error">{detail.error.message}</p>}
      <table><thead><tr><th>Asset</th><th>Kind</th><th>Server</th></tr></thead><tbody>{detail.data?.assets.map(a => <tr key={a.id}><td>{a.identifier}</td><td>{a.kind}</td><td>{servers.data?.find(s => s.id === a.serverId)?.name ?? a.serverId}</td></tr>)}</tbody></table>
      {detail.data?.assets.length === 0 && <p className="empty">No assets mapped to this tenant.</p>}
      {canEdit && <form className={styles.form} onSubmit={addAsset}>
        <label>Kind<select name="kind">{['Domain', 'Mailbox', 'Site', 'SipTrunk', 'Database', 'Container'].map(k => <option key={k}>{k}</option>)}</select></label>
        <label>Identifier<input name="identifier" required placeholder="billing@example.com" /></label>
        <label>Server<select name="server" required><option value="">Choose a server</option>{servers.data?.map(s => <option key={s.id} value={s.id}>{s.name}</option>)}</select></label>
        <button className="btn" disabled={add.isPending}>Map asset</button>
      </form>}{add.error && <p className="error">{add.error.message}</p>}
    </section>}
    <AssetOwnership canEdit={canEdit} />
  </div>
}
