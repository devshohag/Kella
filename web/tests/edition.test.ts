import assert from 'node:assert/strict'
import test from 'node:test'
import { planUsageLabel, visibleInEdition } from '../src/edition.ts'

test('Lite hides Mail, Voice, AI, Risk Map and Tenants navigation', () => {
  for (const path of ['/tenants', '/risk-map', '/mail', '/mail/security', '/voice',
    '/database', '/container', '/kubernetes', '/settings/ai']) {
    assert.equal(visibleInEdition(path, 'lite'), false, path)
  }
})

test('Lite keeps server guard navigation', () => {
  for (const path of ['/panel', '/incidents', '/servers', '/web', '/reports', '/settings/alerts']) {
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
