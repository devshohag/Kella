import assert from 'node:assert/strict'
import test from 'node:test'
import { alertChannelsForEdition, diagnosticChecksForEdition, incidentGuardsForEdition, planUsageLabel, playbookActionsForEdition, reportScopesForEdition, ruleVisibleInEdition, visibleInEdition } from '../src/edition.ts'

test('Lite hides Mail, Voice, Risk Map and Tenants navigation (AI is BYOK, visible)', () => {
  for (const path of ['/tenants', '/risk-map', '/mail', '/mail/security', '/voice',
    '/database', '/container', '/kubernetes', '/admin']) {
    assert.equal(visibleInEdition(path, 'lite'), false, path)
  }
})

test('Lite keeps server guard navigation', () => {
  for (const path of ['/panel', '/incidents', '/servers', '/web', '/reports', '/settings/alerts', '/settings/ai']) {
    assert.equal(visibleInEdition(path, 'lite'), true, path)
  }
})

test('Full edition shows everything', () => {
  assert.equal(visibleInEdition('/mail', 'full'), true)
  assert.equal(visibleInEdition('/risk-map', undefined), true)
})

test('plan usage label reads plainly', () => {
  assert.equal(planUsageLabel(2, 3, 'servers'), '2 of 3 servers')
})

test('Lite alert channels exclude WhatsApp and voice', () => {
  assert.deepEqual(alertChannelsForEdition('lite'),
    ['dashboard', 'telegram', 'email', 'slack', 'discord', 'teams', 'googlechat', 'pagerduty', 'opsgenie', 'webhook'])
  assert.ok(alertChannelsForEdition('full').includes('whatsapp'))
  assert.ok(alertChannelsForEdition(undefined).includes('voice'))
})

test('Lite detection rules exclude Full-only guards', () => {
  for (const code of ['mail.bruteforce_ip', 'voice.toll_fraud', 'database.guard',
    'infrastructure.guard', 'graph.campaign', 'windows.rdp_bruteforce']) {
    assert.equal(ruleVisibleInEdition(code, 'lite'), false, code)
  }
  for (const code of ['ssh.bruteforce', 'server.cpu_high', 'web.spike']) {
    assert.equal(ruleVisibleInEdition(code, 'lite'), true, code)
    assert.equal(ruleVisibleInEdition(code, 'full'), true, code)
  }
  assert.equal(ruleVisibleInEdition('mail.bruteforce_ip', 'full'), true)
})

test('Lite incident guard filter excludes Full-only guards', () => {
  const lite = incidentGuardsForEdition('lite')
  for (const guard of ['mail', 'voice', 'windows', 'database', 'kubernetes']) {
    assert.equal(lite.includes(guard), false, guard)
  }
  for (const guard of ['ssh', 'web', 'container', 'server', 'service', 'uptime']) {
    assert.equal(lite.includes(guard), true, guard)
  }
  assert.ok(incidentGuardsForEdition('full').includes('mail'))
  assert.ok(incidentGuardsForEdition(undefined).includes('kubernetes'))
})

test('Lite report scopes exclude tenant/mail/voice/cluster scopes', () => {
  assert.deepEqual(reportScopesForEdition('lite'), ['organization', 'server'])
  assert.ok(reportScopesForEdition('full').includes('mailbox'))
  assert.ok(reportScopesForEdition(undefined).includes('customer'))
})

test('Lite diagnostic checks exclude mail and Windows logs', () => {
  const lite = diagnosticChecksForEdition('lite', false).map(c => c.value)
  assert.deepEqual(lite, ['proc', 'auth-log'])
  const liteWindows = diagnosticChecksForEdition('lite', true).map(c => c.value)
  assert.equal(liteWindows.some(v => v.startsWith('windows-')), false)
  assert.ok(diagnosticChecksForEdition('full', false).some(c => c.value === 'mail-log'))
  assert.ok(diagnosticChecksForEdition('full', true).some(c => c.value === 'windows-security-log'))
})

test('Lite playbook actions exclude mail hold_sender', () => {
  assert.deepEqual(playbookActionsForEdition(['block_ip', 'hold_sender'], 'lite'), ['block_ip'])
  assert.deepEqual(playbookActionsForEdition(['block_ip', 'hold_sender'], 'full'),
    ['block_ip', 'hold_sender'])
})
