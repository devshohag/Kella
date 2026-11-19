import assert from 'node:assert/strict'
import test from 'node:test'
import { canAdminister, type AuthUser } from '../src/api.ts'

const owner: AuthUser = {
  id: 'owner', name: 'Test owner', email: 'owner@example.test',
  organizationId: 'org', organizationName: 'Test organization',
  role: 'Owner', restricted: false,
}

test('admin panel requires an unrestricted Owner or Admin', () => {
  assert.equal(canAdminister(owner), true)
  assert.equal(canAdminister({ ...owner, role: 'Admin' }), true)
  assert.equal(canAdminister({ ...owner, role: 'Admin', restricted: true }), false)
  assert.equal(canAdminister({ ...owner, role: 'Responder' }), false)
  assert.equal(canAdminister({ ...owner, role: 'Viewer' }), false)
  assert.equal(canAdminister(), false)
})
