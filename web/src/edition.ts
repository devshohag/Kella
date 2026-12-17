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
  const all = ['dashboard', 'telegram', 'email', 'whatsapp', 'voice', 'slack', 'discord', 'webhook']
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
