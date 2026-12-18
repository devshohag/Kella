import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { NavLink, Outlet, useNavigate } from 'react-router-dom'
import { api, canAdminister } from '../api'
import { planUsageLabel, visibleInEdition } from '../edition'
import styles from './Layout.module.css'

const nav = [
  { to: '/panel', label: 'Overview', end: true },
  { to: '/incidents', label: 'Incidents' },
  { to: '/servers', label: 'Servers' },
  { to: '/monitors', label: 'Monitors' },
  { to: '/tenants', label: 'Tenants' },
  { to: '/risk-map', label: 'Risk Map' },
  { to: '/reports', label: 'Reports' },
  { to: '/mail/security', label: 'Mail security' },
]
const guards = [
  { to: '/mail', label: 'Mail Guard', end: true },
  { to: '/web', label: 'Web Guard' },
  { to: '/voice', label: 'Voice Guard' },
  { to: '/database', label: 'Database Guard' },
  { to: '/container', label: 'Docker Guard' },
  { to: '/kubernetes', label: 'Kubernetes Guard' },
]
const settings = [{ to: '/settings/alerts', label: 'Alerts' }]

function Item({ to, label, end, todo }: { to: string; label: string; end?: boolean; todo?: boolean }) {
  return (
    <NavLink to={to} end={end} className={({ isActive }) => `${styles.item} ${isActive ? styles.active : ''}`}>
      {label}
      {todo && <span className={styles.soon}>Soon</span>}
    </NavLink>
  )
}

export function Layout() {
  const navigate = useNavigate()
  const queryClient = useQueryClient()
  const session = useQuery({ queryKey: ['me'], queryFn: api.me, retry: false, staleTime: 30_000 })
  const edition = useQuery({ queryKey: ['edition'], queryFn: api.edition, retry: false, staleTime: 300_000 })
  const isLite = edition.data?.edition === 'lite'
  const plan = useQuery({ queryKey: ['plan'], queryFn: api.plan, retry: false, staleTime: 30_000, enabled: isLite })
  const logout = useMutation({
    mutationFn: api.logout,
    onSuccess: () => {
      queryClient.clear()
      navigate('/', { replace: true })
    },
  })

  return (
    <div className={styles.shell}>
      <aside className={styles.rail}>
        <div className={styles.brand}>
          <svg width="26" height="26" viewBox="0 0 24 24" aria-hidden="true">
            <path d="M12 1.8l8.6 3.6v6.2c0 5.4-3.6 9.9-8.6 11.2-5-1.3-8.6-5.8-8.6-11.2V5.4z" fill="var(--info)" />
            <path d="M12 6.5v10.5M7.5 10.2h9" stroke="#fff" strokeWidth="2" />
          </svg>
          Kella
        </div>
        <nav aria-label="Main">
          {nav.filter((n) => visibleInEdition(n.to, edition.data?.edition)).filter((n) => !session.data?.restricted || ['/incidents', '/risk-map', '/reports', '/mail/security'].includes(n.to)).map((n) => <Item key={n.to} {...n} />)}
          {!session.data?.restricted && <>
            <div className={styles.group}>Guards</div>
            {guards.filter((n) => visibleInEdition(n.to, edition.data?.edition)).map((n) => <Item key={n.to} {...n} />)}
            <hr className={styles.rule} />
            {settings.map((n) => <Item key={n.to} {...n} />)}
          </>}
          {canAdminister(session.data) && <>
            {visibleInEdition('/admin', edition.data?.edition) && <Item to="/admin" label="Admin panel" end />}
            {visibleInEdition('/settings/ai', edition.data?.edition) && <Item to="/settings/ai" label="AI settings" />}
            <Item to="/settings/audit" label="Audit log" />
          </>}
        </nav>
        {isLite && plan.data?.limits && (
          <div className={styles.plan}>
            <div className={styles.planTitle}>Lite plan{plan.data.tier ? ` · Tier ${plan.data.tier}` : ''}</div>
            <div>{planUsageLabel(plan.data.usage.servers, plan.data.limits.servers, 'servers')}</div>
            <div>{planUsageLabel(plan.data.usage.members, plan.data.limits.members, 'members')}</div>
            <div>{planUsageLabel(plan.data.usage.monitors, plan.data.limits.monitors, 'monitors')}</div>
            <a className={styles.upgrade} href="https://appsumo.com/account/" target="_blank" rel="noreferrer">
              Upgrade on AppSumo
            </a>
          </div>
        )}
        <div className={styles.account}>
          <div className={styles.who}>{session.data?.name ?? 'Signed in'}</div>
          <div className={styles.email}>{session.data?.email}</div>
          <button className={styles.signout} onClick={() => logout.mutate()} disabled={logout.isPending}>
            {logout.isPending ? 'Signing out…' : 'Sign out'}
          </button>
          {logout.isError && <p role="alert">Sign-out failed. Try again.</p>}
        </div>
      </aside>
      <main className={styles.main}>
        {session.data?.emailVerified === false && (
          <div role="alert" style={{
            marginBottom: 16, padding: '12px 16px', borderRadius: 10,
            border: '1px solid var(--warn, #e08a0b)', background: 'var(--warn-bg, #fdf3e3)',
          }}>
            <strong>Verify your email</strong> — server enrollment, monitors, alert channels and your status page stay locked until you open
            the verification link we sent to {session.data.email}.{' '}
            <button className="btn" onClick={() => api.resendVerification(session.data!.email)}>
              Resend link
            </button>
          </div>
        )}
        <Outlet />
      </main>
    </div>
  )
}
