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
])

export function visibleInEdition(path: string, edition: Edition | undefined): boolean {
  if (edition !== 'lite') return true
  return !liteHiddenPaths.has(path)
}

export function planUsageLabel(used: number, limit: number, noun: string): string {
  return `${used} of ${limit} ${noun}`
}
