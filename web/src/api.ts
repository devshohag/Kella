// Typed client for the dashboard API (SPEC §14). Keep types in sync with backend/src/Kella.Api/Endpoints.

export type Severity = 'Info' | 'Warning' | 'Critical' | 'Down'
export interface EditionInfo { edition: 'full' | 'lite' }
export interface PlanUsage {
  edition: 'full' | 'lite'
  tier: number | null
  source: string | null
  limits: {
    servers: number; monitors: number; monitorIntervalSec: number
    retentionDays: number; members: number; webGuard: boolean; whiteLabel: boolean
  } | null
  usage: { servers: number; members: number; monitors: number }
}
export interface Monitor {
  id: string; name: string; kind: 'http' | 'tcp' | 'heartbeat'
  target: string; port: number | null; intervalSec: number; graceSec: number
  enabled: boolean; showOnStatusPage: boolean
  status: 'unknown' | 'up' | 'down'; consecutiveFailures: number
  lastCheckedAt: string | null; lastSuccessAt: string | null; lastFailureAt: string | null
  lastPingAt: string | null; lastLatencyMs: number | null; lastStatusCode: number | null
  lastError: string | null; sslExpiresAt: string | null; domainExpiresAt: string | null
  pingUrl: string | null
  keyword: string | null; keywordMustContain: boolean
  responseTimeThresholdMs: number | null; pausedUntil: string | null
  /** List endpoint only: 30-day uptime and per-day buckets (checks=0 = no data). */
  uptimePct30d: number | null
  days: { date: string; checks: number; failures: number; uptimePct: number | null }[] | null
  /** List endpoint only: last 48 latencies from the past 24h, oldest first. */
  recentLatencies: { ts: string; latencyMs: number; ok: boolean }[] | null
  /** 1 = single check location, 2 = second-location confirmation configured. */
  checkLocations?: number
}
export interface MonitorInput {
  name: string; kind: string; target: string | null; port: number | null
  intervalSec: number | null; graceSec: number | null; enabled: boolean; showOnStatusPage: boolean
  keyword?: string | null; keywordMustContain?: boolean; responseTimeThresholdMs?: number | null
}
export interface ImportCandidate {
  name: string; kind: string; target: string | null; port: number | null
  intervalSec: number; keyword: string | null; keywordMustContain: boolean
  supported: boolean; reason: string | null; duplicate: boolean
}
export interface MonitorHistory {
  uptimePct: number | null
  checks: { ts: string; ok: boolean; latencyMs: number | null; statusCode: number | null; error: string | null }[]
}
export interface StatusPageSettings { slug: string | null; title: string; enabled: boolean }
export interface PublicStatus {
  title: string; updatedAt: string
  monitors: { name: string; status: string; uptimePct: number | null }[]
}
export interface BlacklistData {
  servers: { id: string; name: string; ip: string | null }[]
  reputations: {
    ip: string; listed: boolean; returnCode: string | null; listedSince: string | null; lastChecked: string
    listedCount: number; sourceCount: number
    sources: { source: string; status: string; returnCode: string | null; lastSeenAt: string }[]
  }[]
  history: { ip: string; source: string; status: string; returnCode: string | null; firstSeenAt: string; lastSeenAt: string }[]
}
export type SshRuleParameters = { failureThreshold: number; windowMinutes: number; blockTtlSeconds: number }
export type IncidentStatus = 'Open' | 'Contained' | 'Resolved'

export interface IncidentListItem {
  id: string
  number: string
  title: string
  plainLine?: string
  severity: Severity
  status: IncidentStatus
  openedAt: string
  type?: string
  updatedAt: string
  assignedToId: string | null
  acknowledgedAt: string | null
}

export interface Overview {
  serversOnline: number
  serversTotal: number
  tenants: number
  openIncidents: number
  pendingApprovals: number
  activeIncidents: IncidentListItem[]
  attacks: HourlyActivity
  cveExposures?: number
}

/** Event counts per hour for the last 24 hours, oldest first (HourlyActivityDto). */
export interface HourlyActivity {
  start: string
  series: { key: string; label: string; counts: number[] }[]
}

export interface ServerListItem {
  id: string
  name: string
  publicIp: string | null
  status: 'Pending' | 'Online' | 'Offline' | 'Disabled' | 'Degraded'
  detected: string[]
  capabilities?: Record<string, string>
  guards: string[]
  lastSeenAt: string | null
  lastHeartbeatAt?: string | null
  pausedUntil?: string | null
  failedServices?: string[]
  servicesCheckedAt?: string | null
  containersJson?: string | null
  containersCheckedAt?: string | null
  softwareJson?: string | null
  softwareCheckedAt?: string | null
  cveExposuresJson?: string | null
  cveCheckedAt?: string | null
}
export interface SoftwarePackage { name: string; version: string }
export interface CveExposure {
  cveId: string; package: string; version: string; confidence: 'version' | 'product'
  title: string; dateAdded: string; ransomware: boolean; incidentId: string | null
}
export interface ContainerRow { name: string; image: string; state: string; restarts: number }

export interface HostMetrics {
  ts: string
  cpuPct: number | null
  memPct: number | null
  diskPct: number | null
  load1: number | null
  uptimeSec: number | null
}

export interface FileChangeItem {
  id: string
  ts: string
  path: string
  change: 'created' | 'modified' | 'deleted' | 'permissions'
  previousMode: string | null
  mode: string | null
}

export interface EnrollmentKey {
  id: string
  key: string
  expiresAt: string
  installCommand: string
}

export interface KellaAction {
  id: string
  kind: string
  params: Record<string, string>
  mode: 'Auto' | 'Approval'
  status: string
  label: string | null
  createdAt?: string
  executedAt?: string | null
  expiresAt?: string | null
  resultJson?: string | null
}

export interface MailFilterRecord {
  id: string
  serverId: string
  tenantId: string | null
  workspaceId: string | null
  assetId: string | null
  ts: string
  attrs: Record<string, string>
  stale?: boolean
  ambiguous?: boolean
}
export interface MailFilterPolicyInput { expectedVersion: string; spamThreshold: number; rejectThreshold: number }
export interface MailSecurityData {
  from: string
  to: string
  truncated: boolean
  hasMore: boolean
  messages: MailFilterRecord[]
  filters: MailFilterRecord[]
  actions: KellaAction[]
  totals: Record<string, number>
  categories: Record<string, number>
  hourly: { at: string; count: number }[]
  customers: { id: string; name: string }[]
}

function mailSecurityQuery(customer: string, days: number) {
  const to = new Date()
  return new URLSearchParams({
    from: new Date(to.getTime() - days * 86400000).toISOString(), to: to.toISOString(),
    ...(customer ? { tenantId: customer } : {}),
  }).toString()
}

export type InfrastructureModule = 'database' | 'container' | 'kubernetes'

export interface InfrastructureView {
  inventory: { id: string; assetId: string | null; ts: string; attrs: Record<string, string> }[]
  activity: { id: string; assetId: string | null; ts: string; type: string; attrs: Record<string, string> }[]
  actions: KellaAction[]
  capabilities: Record<string, string>
}

export interface IncidentEvent {
  id: string
  ts: string
  module: string
  type: string
  severity: Severity
  sourceIp: string | null
  attrs: Record<string, string>
}

export interface IncidentAnalysisState {
  enabled: boolean
  status: 'Disabled' | 'Pending' | 'Running' | 'Failed' | 'Unsupported' | 'Succeeded'
  model: string | null
  analysis: { whatHappened: string; impact: string; recommendedActions: string[]; customerNote: string
    confidence: 'low' | 'medium' | 'high'; evidenceReferences: string[] } | null
}

export interface AiProviderSettings {
  credentialStorageReady: boolean
  enabled: boolean
  provider: string
  model: string
  hasKey: boolean
  baseUrl: string | null
  models: Record<string, string>
}

export interface IncidentDetail {
  graph?: { impact: string | null; focus: string | null; highlight: string[] } | null
  webSiteId?: string | null
  voiceTrunkId?: string | null
  incident: IncidentListItem
  summary: string
  findings: { id: string; ruleCode: string; title: string; evidence: Record<string, string>; firstSeen: string }[]
  actions: KellaAction[]
  actionResults?: Record<string, string | null>
  events?: IncidentEvent[]
  scope?: { serverId: string | null; workspaceId: string | null; tenantId: string | null; assetId: string | null }
  actionRisks?: Record<string, string>
  reversibleActions?: string[]
  adminApprovalActions?: string[]
  history?: { id: string; ts: string; verb: string; actorId: string }[]
  notifications?: { id: string; channel: string; recipient: string; status: string; providerOutcome: string | null;
    isEscalation: boolean; attempts: number; nextAttemptAt: string | null; createdAt: string; sentAt: string | null }[]
}

export interface ReportRange { from: string; to: string; kind: string; targetId: string | null }
export interface ReportSummarySettings {
  schedule: { daily: boolean; weekly: boolean; sendAt: string; recipients: string[]; includeAi: boolean }
  contacts: { id: string; name: string; email: string }[]
  deliveries: { periodKey: string; recipientEmail: string; status: string; attempts: number; updatedAt: string }[]
  timeZone: string
  smtpConfigured: boolean
}
export interface OperationalReport {
  range: ReportRange
  incidents: { id: string; number: number; type: string; severity: Severity; status: IncidentStatus; openedAt: string;
    acknowledgementSeconds: number | null; containmentSeconds: number | null }[]
  findings: { id: string; incidentId: string | null; rule: string; severity: Severity; at: string }[]
  actions: { id: string; incidentId: string | null; kind: string; outcome: string; executedAt: string | null }[]
  health: { serverId: string; eventType: string; severity: Severity; at: string }[]
  aiAnalyses: { incidentId: string; provider: string | null; explanation: NonNullable<IncidentAnalysisState['analysis']> }[]
  truncated: boolean
}

export interface AuthUser {
  id: string
  email: string
  name: string
  role: 'Owner' | 'Admin' | 'Responder' | 'Viewer'
  organizationId: string
  organizationName: string
  restricted: boolean
  emailVerified?: boolean
}

export function canAdminister(user?: AuthUser) {
  return user != null && !user.restricted && (user.role === 'Owner' || user.role === 'Admin')
}

export interface LoginResult {
  totpSetupRequired: boolean
  setupToken: string | null
  user: AuthUser | null
}

export interface TotpSetup {
  secret: string
  otpauthUri: string
}

export interface Tenant { id: string; name: string; contactEmail: string | null; plan: string; status: string }
export interface Workspace { id: string; name: string }
export interface Asset { id: string; tenantId: string | null; workspaceId: string | null; serverId: string | null; kind: string; identifier: string }
export interface AssetMapping { tenantId: string | null; workspaceId: string | null; serverId: string; kind: string; identifier: string }
export interface GuardData {
  hourly: HourlyActivity
  events: (IncidentEvent & { serverId: string; assetId: string | null; tenantId: string | null })[]
  incidents: { id: string; number: number; title: string; severity: Severity; status: IncidentStatus }[]
  assets: Asset[]
  customers: Pick<Tenant, 'id' | 'name'>[]
  voiceTrunks: { id: string; identifier: string; tenantId: string | null; serverId: string | null;
    observedStarts: number; observedEnds: number; unmatchedStarts: number; peakMatchedConcurrency: number;
    capped: boolean; lastActivity: string | null; hasRecordedRestriction: boolean }[]
  webSites: { id: string; identifier: string; tenantId: string | null; serverId: string | null;
    source: IncidentEvent | null; scan: IncidentEvent | null;
    traffic: Pick<IncidentEvent, 'ts' | 'attrs'>[]; wafModes: string[] }[]
  servers: { id: string; name: string; status: string; mailSetup?: {
    detected: string[]
    postfixVersion: string | null
    dovecotVersion: string | null
    postfixVersionStatus: string
    dovecotVersionStatus: string
    postfixConfig: string | null
    dovecotConfig: string | null
    logSource: string | null
    authIdentityObservedAt: string | null
    reportedPublicIp: string | null
    smtpSendingIp?: string | null
    smtpBindV4: string | null
    smtpBindV6: string | null
  } | null; voiceSetup?: { detected: string[]; version: string | null; securityLog: string | null; callLog: string | null;
    eventSocket: string | null; trunkControl: string | null } | null }[]
  reputation: { id: string; ip: string; listed: boolean; lastChecked: string; listedSince: string | null;
    returnCode: string | null; incidentId: string | null }[]
  reputationHistory?: { id: string; ip: string; source: string; status: string; returnCode: string | null;
    firstSeenAt: string; lastSeenAt: string }[]
  spamhausConfigured?: boolean
  queueHistory: { id: string; serverId: string; ts: string; attrs: Record<string, string> }[]
  pendingActions: { id: string; incidentId: string; label: string; kind: string; createdAt: string }[]
  restricted: boolean
  since: string
}
export interface AlertRoute { severity: Severity; channels: string[] }
export interface OrgAlertChannel { id: string; kind: 'slack' | 'discord' | 'teams' | 'googlechat' | 'pagerduty' | 'opsgenie' | 'webhook'; name: string; url: string; enabled: boolean; hasSecret: boolean }
export interface SupportLicense {
  licenseKey: string; tier: number; status: string; organizationId: string | null
  activatedAt: string | null; deactivatedAt: string | null; lastEvent: string | null
  organization: { id: string; name: string } | null
  events: { event: string; eventTimestamp: string; receivedAt: string }[]
}
export interface AlertSettings { routes: AlertRoute[]; supportedChannels: string[] }
export interface AlertContact { id: string; name: string; email: string; phone: string | null; telegramChatId: string | null }
export interface OnCallPolicy { timeZone: string; quietStart: string | null; quietEnd: string | null;
  primary: string[]; backup: string[]; escalationMinutes: number; reminderMinutes?: number; reminderMax?: number }
export interface OnCallSettings { policy: OnCallPolicy; contacts: AlertContact[]; configured: Record<string, boolean> }
export interface AuditEntry { id: string; ts: string; actorType: string; actorId: string; verb: string; target: string }

let refreshingSession: Promise<boolean> | undefined

function refreshSession() {
  refreshingSession ??= fetch('/api/auth/refresh', {
    method: 'POST',
    credentials: 'include',
    headers: { 'X-Kella-Request': '1' },
  }).then(response => response.ok).finally(() => { refreshingSession = undefined })
  return refreshingSession
}

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const headers = new Headers(init?.headers)
  headers.set('Content-Type', 'application/json')
  headers.set('X-Kella-Request', '1')
  const options: RequestInit = { credentials: 'include', ...init, headers }
  let res = await fetch(path, options)
  if (res.status === 401 && (path === '/api/auth/me' || !path.startsWith('/api/auth/')) && await refreshSession())
    res = await fetch(path, options)
  if (!res.ok) {
    let detail = `${res.status} ${res.statusText}`
    try {
      const problem = await res.json()
      detail = problem.detail ?? problem.title ?? detail
    } catch { /* not JSON */ }
    throw new Error(detail)
  }
  return res.status === 204 ? (undefined as T) : res.json()
}

export interface GraphNode { id: string; type: string; key: string; properties: Record<string, string>;
  tenantId: string | null; workspaceId: string | null; firstSeen: string; lastSeen: string }
export interface GraphEdge { id: string; type: string; from: string; to: string; count: number; firstSeen: string;
  lastSeen: string; properties: Record<string, string> }
export interface AwsStatus { lastAttemptAt: string | null; lastSuccessAt: string | null; state: string; error: string | null;
  instances: number; securityGroups: number; loadBalancers: number; roles: number; stale: boolean }
export interface GraphStatus { enabled: boolean; nodes: number; edges: number; backfilledAt: string | null;
  reconciledAt: string | null; limitReached: string | null; sources?: { agent: string | null; aws: AwsStatus | null } }
export interface VulnerabilityRow { edgeId: string; advisory: string; package: string; severity: string; installed: string;
  fixed: string | null; container: string; server: string; reachability: string; publicIps: string[]; customers: number;
  score: number; state: string; scannerStatus: string | null }
export interface GraphPage<T> { computedAt: string | null; durationMs: number | null; total: number; items: T[] }
export interface PathStep { edge: string; from: string; to: string }
export interface Impact { nodeId: string; type: string; key: string; name: string | null; tenantId: string | null; path: PathStep[] }
export interface BlastRadius { startId: string; startType: string; startKey: string; depth: number; tenants: Impact[];
  assets: Impact[]; sharedSendingIps: { nodeId: string; ip: string; tenants: number; otherTenants: string[] }[]; truncated: boolean }
export interface ExposureRow { serverNodeId: string; serverId: string; server: string; publicIps: string[];
  services: { name: string; version: string | null; ports: string; exposure: string }[]; tenants: string[]; tenantIds: string[] }
export interface RiskRow { nodeId: string; type: string; key: string; name: string; tenantId: string | null; score: number;
  contributions: { factor: string; value: number; reason: string; edges: string[] }[] }
export interface CampaignRow { attackerId: string; ip: string; tenants: number; guards: number; servers: number; attempts: number;
  firstSeen: string; lastSeen: string; targets: { nodeId: string; type: string; key: string; guard: string | null; count: number }[] }

export interface SignupInput { name: string; email: string; password: string; organizationName: string; licenseKey: string | null }

export const api = {
  signup: (input: SignupInput) => request<{
    organizationId: string; totpSetupRequired: boolean
    emailVerificationRequired: boolean; emailSent: boolean
  }>(input.licenseKey ? '/api/appsumo/signup' : '/api/auth/signup',
    { method: 'POST', body: JSON.stringify(input) }),
  verifyEmail: (token: string) => request<{ verified: boolean; email: string }>(
    '/api/auth/verify-email', { method: 'POST', body: JSON.stringify({ token }) }),
  resendVerification: (email: string) => request<{ message: string }>(
    '/api/auth/resend-verification', { method: 'POST', body: JSON.stringify({ email }) }),
  mailSecurity: (customer: string, days: number, offset = 0, decision = '', held = false) => request<MailSecurityData>('/api/mail-security?' +
    mailSecurityQuery(customer, days) + '&offset=' + offset + '&decision=' + encodeURIComponent(decision) + '&held=' + held),
  mailSecurityReportUrl: (customer: string, days: number) => '/api/mail-security/report.csv?' + mailSecurityQuery(customer, days),
  mailSecurityMessage: (id: string) => request<{ message: MailFilterRecord; actions: KellaAction[] }>('/api/mail-security/messages/' + id),
  mailSecurityRelease: (id: string) => request<{ id: string }>('/api/mail-security/messages/' + id + '/release', { method: 'POST' }),
  mailSecurityPolicy: (id: string, policy: MailFilterPolicyInput) => request<{ id: string }>('/api/mail-security/filters/' + id + '/policy',
    { method: 'POST', body: JSON.stringify(policy) }),
  graphStatus: () => request<GraphStatus>('/api/graph/status'),
  setGraph: (enabled: boolean) => request<void>('/api/settings/graph', { method: 'PUT', body: JSON.stringify({ enabled }) }),
  refreshGraph: () => request<void>('/api/graph/refresh', { method: 'POST' }),
  graphNodes: (type: string, search: string) => request<GraphNode[]>(
    `/api/graph/nodes?type=${encodeURIComponent(type)}&search=${encodeURIComponent(search)}`),
  graphNeighborhood: (id: string, depth = 2) => request<{ nodes: { node: GraphNode; depth: number }[]; edges: GraphEdge[];
    truncated: boolean }>(`/api/graph/nodes/${id}/neighborhood?depth=${depth}`),
  blastRadius: (id: string) => request<BlastRadius>(`/api/graph/nodes/${id}/blast-radius?depth=4`),
  graphExposure: () => request<GraphPage<ExposureRow>>('/api/graph/exposure?limit=200'),
  graphRisk: () => request<GraphPage<RiskRow>>('/api/graph/risk?limit=200'),
  graphVulnerabilities: () => request<GraphPage<VulnerabilityRow>>('/api/graph/vulnerabilities?limit=50'),
  acknowledgeVulnerability: (id: string) => request<void>(`/api/graph/vulnerabilities/${id}/acknowledge`, { method: 'POST' }),
  awsSettings: () => request<{ roleArn: string | null; regions: string[]; externalId: string | null; status: AwsStatus | null;
    permissions: string[] }>('/api/settings/graph/aws'),
  saveAws: (roleArn: string, regions: string[]) => request<{ externalId: string }>('/api/settings/graph/aws',
    { method: 'PUT', body: JSON.stringify({ roleArn, regions }) }),
  graphCampaigns: () => request<GraphPage<CampaignRow>>('/api/graph/campaigns?limit=50'),
  processing: () => request<{ unpublished: number; awaitingProcessing: number; oldestPendingSeconds: number }>('/api/processing'),
  audit: (offset: number, incidentId?: string) => request<{ entries: AuditEntry[]; hasMore: boolean }>(
    `/api/audit?offset=${offset}${incidentId ? `&incidentId=${encodeURIComponent(incidentId)}` : ''}`),
  tenants: () => request<Tenant[]>('/api/tenants'),
  workspaces: () => request<Workspace[]>('/api/workspaces'),
  confirmMailCampaign: (workspaceId: string, tenantId: string, sentAt: string) =>
    request<{ id: string }>('/api/guards/mail/campaigns', {
      method: 'POST', body: JSON.stringify({ workspaceId, tenantId, sentAt }),
    }),
  requestSiteFileAction: (id: string, restore: boolean) => request<{ id: string }>(
    restore ? `/api/guards/web/actions/${id}/restore-file` : `/api/guards/web/findings/${id}/quarantine`,
    { method: 'POST' }),
  assets: () => request<Asset[]>('/api/assets'),
  createWorkspace: (name: string) => request<Workspace>('/api/workspaces', { method: 'POST', body: JSON.stringify({ name }) }),
  saveAsset: ({ id, input }: { id?: string; input: AssetMapping }) =>
    request<Asset>(id ? `/api/assets/${id}` : '/api/assets', { method: id ? 'PUT' : 'POST', body: JSON.stringify(input) }),
  tenant: (id: string) => request<{ tenant: Tenant; assets: Asset[] }>(`/api/tenants/${id}`),
  createTenant: (input: { name: string; contactEmail: string }) => request<Tenant>('/api/tenants', { method: 'POST', body: JSON.stringify(input) }),
  addAsset: (input: { tenantId: string; serverId: string; kind: string; identifier: string }) => request<Asset>(`/api/tenants/${input.tenantId}/assets`, { method: 'POST', body: JSON.stringify(input) }),
  guard: (module: string) => request<GuardData>(`/api/guards/${module}`),
  voicePrefixes: (id: string) => request<{ allowed: string[]; highRisk: string[] }>(`/api/guards/voice/trunks/${id}/prefixes`),
  saveVoicePrefixes: (id: string, allowed: string[], highRisk: string[]) =>
    request<void>(`/api/guards/voice/trunks/${id}/prefixes`, {
      method: 'PUT', body: JSON.stringify({ allowed, highRisk }),
    }),
  requestVoiceRestriction: (id: string) => request<{ id: string }>(`/api/guards/voice/incidents/${id}/restrict`, { method: 'POST' }),
  requestVoiceRestore: (id: string) => request<{ id: string }>(`/api/guards/voice/actions/${id}/request-restore`, { method: 'POST' }),
  alertSettings: () => request<AlertSettings>('/api/settings/alerts'),
  actionPolicy: () => request<{ paused: boolean }>('/api/settings/actions'),
  ipAllowlist: () => request<{ entries: string[] }>('/api/settings/actions/ip-allowlist'),
  saveIpAllowlist: (entries: string[]) => request<void>('/api/settings/actions/ip-allowlist', { method: 'PUT', body: JSON.stringify({ entries }) }),
  rulePolicies: (scope: string) => request<{ code: string; mode: string | null; effectiveMode: string; availableActions: string[]; playbookActions: string[] | null }[]>(
    `/api/settings/actions/rules${scope}`),
  sshRuleParameters: () => request<SshRuleParameters>('/api/settings/actions/rules/ssh.bruteforce/parameters'),
  saveSshRuleParameters: (input: SshRuleParameters) => request<void>('/api/settings/actions/rules/ssh.bruteforce/parameters',
    { method: 'PUT', body: JSON.stringify(input) }),
  setRulePolicy: ({ code, mode, scope }: { code: string; mode: string; scope: string }) => request<void>(
    `/api/settings/actions/rules/${encodeURIComponent(code)}${scope}`,
    { method: 'PUT', body: JSON.stringify({ mode }) }),
  setPlaybook: ({ code, scope, actions }: { code: string; scope: string; actions: string[] | null }) => request<void>(
    `/api/settings/actions/rules/${encodeURIComponent(code)}/playbook${scope}`,
    { method: 'PUT', body: JSON.stringify({ actions }) }),
  setActionPause: (paused: boolean) => request<void>('/api/settings/actions', { method: 'PUT', body: JSON.stringify({ paused }) }),
  saveAlertSettings: (routes: AlertRoute[]) => request<void>('/api/settings/alerts', { method: 'PUT', body: JSON.stringify({ routes }) }),
  testAlert: (channel: string) => request<void>(`/api/settings/alerts/test/${channel}`, { method: 'POST' }),
  alertChannels: () => request<OrgAlertChannel[]>('/api/settings/alerts/channels'),
  addAlertChannel: (input: { kind: string; name: string; url: string; secret: string | null }) =>
    request<OrgAlertChannel>('/api/settings/alerts/channels', { method: 'POST', body: JSON.stringify(input) }),
  deleteAlertChannel: (id: string) => request<void>(`/api/settings/alerts/channels/${id}`, { method: 'DELETE' }),
  testAlertChannel: (id: string) => request<void>(`/api/settings/alerts/channels/${id}/test`, { method: 'POST' }),
  supportLicense: (key: string) => request<SupportLicense>(`/api/support/licenses/${encodeURIComponent(key)}`),
  onCall: () => request<OnCallSettings>('/api/settings/alerts/on-call'),
  saveOnCall: (policy: OnCallPolicy) => request<void>('/api/settings/alerts/on-call', { method: 'PUT', body: JSON.stringify(policy) }),
  saveAlertContact: ({ id, phone, telegramChatId }: AlertContact) => request<void>(`/api/settings/alerts/contacts/${id}`,
    { method: 'PUT', body: JSON.stringify({ phone, telegramChatId }) }),
  me: () => request<AuthUser>('/api/auth/me'),
  edition: () => request<EditionInfo>('/api/edition'),
  plan: () => request<PlanUsage>('/api/plan'),
  monitors: () => request<Monitor[]>('/api/monitors'),
  createMonitor: (input: MonitorInput) => request<Monitor>('/api/monitors', { method: 'POST', body: JSON.stringify(input) }),
  updateMonitor: (id: string, input: MonitorInput) => request<Monitor>(`/api/monitors/${id}`, { method: 'PUT', body: JSON.stringify(input) }),
  deleteMonitor: (id: string) => request<void>(`/api/monitors/${id}`, { method: 'DELETE' }),
  monitorHistory: (id: string) => request<MonitorHistory>(`/api/monitors/${id}/history`),
  importPreview: (input: { apiKey?: string; payload?: string }) =>
    request<{ items: ImportCandidate[] }>('/api/monitors/import/preview',
      { method: 'POST', body: JSON.stringify(input) }),
  importMonitors: (items: MonitorInput[]) =>
    request<{ created: Monitor[]; skipped: { name: string; reason: string }[] }>('/api/monitors/import',
      { method: 'POST', body: JSON.stringify({ items }) }),
  regeneratePingToken: (id: string) => request<Monitor>(`/api/monitors/${id}/ping-token`, { method: 'POST' }),
  pauseMonitor: (id: string, minutes: number) => request<Monitor>(`/api/monitors/${id}/pause`, { method: 'POST', body: JSON.stringify({ minutes }) }),
  pauseServer: (id: string, minutes: number) => request<ServerListItem>(`/api/servers/${id}/pause`, { method: 'POST', body: JSON.stringify({ minutes }) }),
  statusPage: () => request<StatusPageSettings>('/api/status-page'),
  saveStatusPage: (input: { slug: string; title: string; enabled: boolean }) =>
    request<StatusPageSettings>('/api/status-page', { method: 'PUT', body: JSON.stringify(input) }),
  publicStatus: (slug: string) => request<PublicStatus>(`/api/public/status/${encodeURIComponent(slug)}`),
  blacklist: () => request<BlacklistData>('/api/blacklist'),
  checkBlacklist: () => request<{ ok: boolean }>('/api/blacklist/check', { method: 'POST' }),
  login: (email: string, password: string, totpCode?: string) =>
    request<LoginResult>('/api/auth/login', { method: 'POST', body: JSON.stringify({ email, password, totpCode: totpCode || null }) }),
  logout: () => request<void>('/api/auth/logout', { method: 'POST' }),
  totpSetup: (setupToken: string) =>
    request<TotpSetup>('/api/auth/totp/setup', { method: 'POST', body: JSON.stringify({ setupToken }) }),
  totpEnable: (setupToken: string, code: string) =>
    request<AuthUser>('/api/auth/totp/enable', { method: 'POST', body: JSON.stringify({ setupToken, code }) }),
  overview: () => request<Overview>('/api/overview'),
  servers: () => request<ServerListItem[]>('/api/servers'),
  runDiagnostic: (id: string, name: string) => request<{ id: string }>(`/api/servers/${id}/diagnostics`,
    { method: 'POST', body: JSON.stringify({ name }) }),
  diagnostic: (id: string, actionId: string) => request<{ status: string; output: string | null }>(
    `/api/servers/${id}/diagnostics/${actionId}`),
  server: (id: string) => request<ServerListItem>(`/api/servers/${id}`),
  serverMetrics: (id: string) => request<HostMetrics[]>(`/api/servers/${id}/metrics`),
  windowsActivity: (id: string) => request<IncidentEvent[]>(`/api/servers/${id}/windows-activity`),
  infrastructure: (module: InfrastructureModule, id: string) => request<InfrastructureView>(`/api/guards/infrastructure/${module}/${id}`),
  pauseInfrastructure: (id: string) => request<{ id: string }>(`/api/guards/infrastructure/assets/${id}/pause`, { method: 'POST' }),
  resumeInfrastructure: (id: string) => request<{ id: string }>(`/api/guards/infrastructure/actions/${id}/resume`, { method: 'POST' }),
  setMailSendingIp: (id: string, address: string | null) => request<void>(`/api/servers/${id}/mail-sending-ip`,
    { method: 'PUT', body: JSON.stringify({ address }) }),
  serverFileChanges: (id: string) => request<FileChangeItem[]>(`/api/servers/${id}/file-changes`),
  serverPackageUpdates: async (id: string) => (await request<{ ts: string; total: number; security: number } | undefined>(
    `/api/servers/${id}/package-updates`)) ?? null,
  enrollmentContext: () => request<{ currentIp: string | null; allowlist: string[] }>('/api/servers/enrollment-context'),
  createEnrollmentKey: (allowlistEntries: string[] = []) => request<EnrollmentKey>('/api/servers/enrollment-keys', {
    method: 'POST', body: JSON.stringify({ allowlistEntries }),
  }),
  enrollmentServer: async (id: string) => (await request<ServerListItem | undefined>(`/api/servers/enrollment-keys/${id}/server`)) ?? null,
  incidents: (status?: IncidentStatus, type?: string, serverId?: string,
    options?: { severity?: Severity; search?: string; offset: number; limit: number }) => {
    const params = new URLSearchParams()
    if (status) params.set('status', status)
    if (type) params.set('type', type)
    if (serverId) params.set('serverId', serverId)
    if (options?.severity) params.set('severity', options.severity)
    if (options?.search) params.set('search', options.search)
    if (options) {
      params.set('offset', String(options.offset))
      params.set('limit', String(options.limit))
    }
    const qs = params.toString()
    return request<IncidentListItem[]>(`/api/incidents${qs ? `?${qs}` : ''}`)
  },
  incident: (id: string) => request<IncidentDetail>(`/api/incidents/${id}`),
  incidentAnalysis: (id: string) => request<IncidentAnalysisState>(`/api/incidents/${id}/analysis`),
  operationalReport: (range: ReportRange) => {
    const query = new URLSearchParams({ from: range.from, to: range.to, kind: range.kind })
    if (range.targetId) query.set('targetId', range.targetId)
    return request<OperationalReport>(`/api/reports?${query}`)
  },
  reportExportLink: (range: ReportRange, format: 'csv' | 'html' | 'pdf') => request<{ url: string }>('/api/reports/export-link',
    { method: 'POST', body: JSON.stringify({ range, format }) }),
  reportSummarySettings: () => request<ReportSummarySettings>('/api/reports/summary'),
  saveReportSummarySettings: (schedule: ReportSummarySettings['schedule']) => request<void>('/api/reports/summary',
    { method: 'PUT', body: JSON.stringify(schedule) }),
  regenerateIncidentAnalysis: (id: string) => request<void>(`/api/incidents/${id}/analysis/regenerate`, { method: 'POST' }),
  aiProviderSettings: () => request<AiProviderSettings>('/api/settings/ai'),
  saveAiProviderSettings: (input: { enabled: boolean; provider: string; model: string; apiKey: string | null; clearApiKey: boolean; baseUrl: string | null }) =>
    request<void>('/api/settings/ai', { method: 'PUT', body: JSON.stringify(input) }),
  testAiProvider: () => request<{ ok: boolean; provider: string; model: string; reply: string }>('/api/settings/ai/test', { method: 'POST' }),
  mcpTokenState: () => request<{ hasToken: boolean }>('/api/settings/mcp'),
  createMcpToken: () => request<{ token: string }>('/api/settings/mcp/token', { method: 'POST' }),
  revokeMcpToken: () => request<void>('/api/settings/mcp/token', { method: 'DELETE' }),
  incidentResponders: () => request<{ id: string; name: string }[]>('/api/incidents/responders'),
  updateIncident: (id: string, operation: string, updatedAt: string, assignedToId?: string | null) =>
    request<void>(`/api/incidents/${id}/lifecycle`, { method: 'POST', body: JSON.stringify({ operation, updatedAt, assignedToId }) }),
  approveAction: (id: string, confirmDestructive = false) => request<void>(`/api/actions/${id}/approve`, {
    method: 'POST', ...(confirmDestructive ? { body: JSON.stringify({ confirmDestructive }) } : {}),
  }),
  requestSiteWaf: (incidentId: string, assetId: string, mode: string) => request<{ id: string }>(
    `/api/incidents/${incidentId}/site-waf`, { method: 'POST', body: JSON.stringify({ assetId, mode }) }),
  requestMailRemediation: (id: string, kind: string, queueId?: string) => request<{ id: string }>(
    `/api/actions/${id}/mail-remediation`, { method: 'POST', body: JSON.stringify({ kind, queueId }) }),
  rejectAction: (id: string) => request<void>(`/api/actions/${id}/reject`, { method: 'POST' }),
  releaseAction: (id: string) => request<void>(`/api/actions/${id}/release`, { method: 'POST' }),
  revertAction: (id: string) => request<void>(`/api/actions/${id}/revert`, { method: 'POST' }),
}

export const severityClass: Record<Severity, string> = { Info: '', Warning: 'warn', Critical: 'crit', Down: 'crit' }

export function timeAgo(iso: string | null): string {
  if (!iso) return 'never'
  const s = Math.max(0, Math.round((Date.now() - new Date(iso).getTime()) / 1000))
  if (s < 60) return `${s} s ago`
  if (s < 3600) return `${Math.round(s / 60)} min ago`
  if (s < 86400) return `${Math.round(s / 3600)} h ago`
  return `${Math.round(s / 86400)} d ago`
}
