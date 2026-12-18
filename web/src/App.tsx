import { Navigate, Route, Routes } from 'react-router-dom'
import { useQuery } from '@tanstack/react-query'
import { api } from './api'
import { Layout } from './components/Layout'
import { RequireAuth } from './components/RequireAuth'
import { IncidentDetail, Incidents } from './pages/Incidents'
import { Login } from './pages/Login'
import { Signup } from './pages/Signup'
import { VerifyEmail } from './pages/VerifyEmail'
import { Overview } from './pages/Overview'
import { Servers } from './pages/Servers'
import { Soon } from './pages/Soon'
import { Tenants } from './pages/Tenants'
import { Guard } from './pages/Guard'
import { Alerts } from './pages/Alerts'
import { Audit } from './pages/Audit'
import { Infrastructure } from './pages/Infrastructure'
import { RiskMap } from './pages/RiskMap'
import { Reports } from './pages/Reports'
import { AiSettings } from './pages/AiSettings'
import { MailSecurity } from './pages/MailSecurity'
import { Landing } from './pages/Landing'
import { AdminPanel } from './pages/AdminPanel'
import { Monitors, PublicStatusPage } from './pages/Monitors'
import { useParams } from 'react-router-dom'

function DashboardHome() {
  const session = useQuery({ queryKey: ['me'], queryFn: api.me, staleTime: 30_000 })
  return session.data?.restricted ? <Navigate to="/incidents" replace /> : <Overview />
}

function PublicStatusRoute() {
  const { slug } = useParams()
  return <PublicStatusPage slug={slug ?? ''} />
}

export default function App() {
  return (
    <Routes>
      <Route index element={<Landing />} />
      <Route path="login" element={<Login />} />
      <Route path="signup" element={<Signup />} />
      <Route path="verify-email" element={<VerifyEmail />} />
      <Route path="status/:slug" element={<PublicStatusRoute />} />
      <Route
        element={
          <RequireAuth>
            <Layout />
          </RequireAuth>
        }
      >
        <Route path="panel" element={<DashboardHome />} />
        <Route path="admin" element={<AdminPanel />} />
        <Route path="incidents" element={<Incidents />} />
        <Route path="incidents/:id" element={<IncidentDetail />} />
        <Route path="servers" element={<Servers />} />
        <Route path="monitors" element={<Monitors />} />
        <Route path="tenants" element={<Tenants />} />
        <Route path="risk-map" element={<RiskMap />} />
        <Route path="reports" element={<Reports />} />
        <Route path="mail" element={<Guard module="mail" />} />
        <Route path="mail/security" element={<MailSecurity />} />
        <Route path="web" element={<Guard module="web" />} />
        <Route path="voice" element={<Guard module="voice" />} />
        <Route path="database" element={<Infrastructure key="database" module="database" />} />
        <Route path="container" element={<Infrastructure key="container" module="container" />} />
        <Route path="kubernetes" element={<Infrastructure key="kubernetes" module="kubernetes" />} />
        <Route path="settings/alerts" element={<Alerts />} />
        <Route path="settings/audit" element={<Audit />} />
        <Route path="settings/ai" element={<AiSettings />} />
        <Route path="*" element={<Soon title="Page not found" phase="no phase — check the address" />} />
      </Route>
    </Routes>
  )
}
