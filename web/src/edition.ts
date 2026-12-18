// Lite edition navigation rules (step L3). The API also returns 404 for these
// groups in Lite; hiding them here keeps the dashboard honest and simple.
export type Edition = 'full' | 'lite'

const liteHiddenPaths = new Set([
  '/tenants',
  '/risk-map',
  '/mail',
  '/mail/security',
  '/voice',
  '/database',
  '/container',
  '/kubernetes',
  '/settings/ai',
  '/admin',
])

export function visibleInEdition(path: string, edition: Edition | undefined): boolean {
  if (edition !== 'lite') return true
  return !liteHiddenPaths.has(path)
}

// Alert channels that exist in Lite; WhatsApp and voice-call alerts are Full only.
export function alertChannelsForEdition(edition: Edition | undefined): string[] {
  const all = ['dashboard', 'telegram', 'email', 'whatsapp', 'voice', 'slack', 'discord', 'teams', 'googlechat', 'pagerduty', 'opsgenie', 'webhook']
  return edition === 'lite' ? all.filter(c => c !== 'whatsapp' && c !== 'voice') : all
}

// Detection rules shown in Lite: server/SSH/web only, no mail/voice/database/
// infrastructure/graph/windows rules from the Full edition.
export function ruleVisibleInEdition(code: string, edition: Edition | undefined): boolean {
  if (edition !== 'lite') return true
  return !/^(mail|voice|database|infrastructure|graph|windows)\./.test(code)
}

export function planUsageLabel(used: number, limit: number, noun: string): string {
  return `${used} of ${limit} ${noun}`
}

// Incident "Guard" filter values. Lite only produces SSH/web/server/service/
// container/uptime incidents; mail, voice, windows, database and kubernetes
// guards are Full-only and must not appear as dead filter options in Lite.
export function incidentGuardsForEdition(edition: Edition | undefined): string[] {
  const all = ['ssh', 'mail', 'web', 'voice', 'windows', 'database', 'container', 'kubernetes', 'server', 'service']
  return edition === 'lite'
    ? ['ssh', 'web', 'container', 'server', 'service', 'uptime', 'ssl', 'domain']
    : all
}

// Operational report scopes. Customer (tenant), mailbox, trunk and cluster
// scopes belong to Full-only guards; Lite reports cover the whole account or
// one server.
export function reportScopesForEdition(edition: Edition | undefined): string[] {
  const all = ['organization', 'customer', 'server', 'site', 'mailbox', 'trunk', 'cluster']
  return edition === 'lite' ? ['organization', 'server'] : all
}

// Server diagnostic checks. The mail-log check is Mail Guard (Full only);
// Windows log checks only apply to Windows servers, which Lite cannot enroll.
export function diagnosticChecksForEdition(
  edition: Edition | undefined,
  windowsServer: boolean,
): { value: string; label: string }[] {
  const checks = [{ value: 'proc', label: 'Host uptime source' }]
  if (windowsServer && edition !== 'lite') {
    checks.push(
      { value: 'windows-security-log', label: 'Windows Security log' },
      { value: 'windows-system-log', label: 'Windows System log' },
      { value: 'windows-defender-log', label: 'Microsoft Defender log' },
    )
  } else {
    checks.push({ value: 'auth-log', label: 'Authentication log' })
    if (edition !== 'lite') checks.push({ value: 'mail-log', label: 'Mail log' })
  }
  return checks
}

// Playbook actions offered in Lite; hold_sender is a Mail Guard action.
export function playbookActionsForEdition(actions: string[], edition: Edition | undefined): string[] {
  return edition === 'lite' ? actions.filter(a => a !== 'hold_sender') : actions
}
