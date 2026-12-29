import { expect, it } from 'vitest'
import { randomBytes, toBase64Url } from '../../core'
import { emergencyAccessAfterUse, sealEmergencyAccessCode, generateEmergencyAccessCode } from './emergencyAccessCode'
import { sealSecurityKey, securityKeyRecordAfterUse, withSecurityKey } from './securityKeyUnlock'

const at = '2026-12-10T00:00:00.000Z'
const createdAt = '2026-12-01T00:00:00.000Z'
const target = () => ({ vaultId: crypto.randomUUID(), userId: crypto.randomUUID() })

async function key(owner: ReturnType<typeof target>) {
  return sealSecurityKey({ ...owner, credentialId: toBase64Url(randomBytes(32)), label: 'key', prfSalt: randomBytes(32), prfOutput: randomBytes(32),
    userKek: randomBytes(32), createdAt })
}

it('stamps a security key only while the record still holds it, and keeps keys added meanwhile', async () => {
  const owner = target()
  const used = await key(owner), added = await key(owner)
  const before = withSecurityKey(null, owner, used)
  expect(securityKeyRecordAfterUse(before, before, used.credentialId, at)?.keys[0]?.lastUsedAt).toBe(at)
  expect(securityKeyRecordAfterUse(null, before, used.credentialId, at)).toBeNull()
  expect(securityKeyRecordAfterUse(withSecurityKey(null, owner, added), before, used.credentialId, at)).toBeNull()
  expect(securityKeyRecordAfterUse(withSecurityKey(before, owner, added), before, used.credentialId, at)?.keys.map(item => [item.credentialId, item.lastUsedAt]))
    .toEqual(expect.arrayContaining([[used.credentialId, at], [added.credentialId, undefined]]))
})

it('does not bring back an emergency access record that was revoked or replaced during the unlock', async () => {
  const owner = target()
  const make = () => sealEmergencyAccessCode({ ...owner, code: generateEmergencyAccessCode(), userKek: randomBytes(32), createdAt })
  const before = await make(), replaced = await make()
  expect(emergencyAccessAfterUse(before, before, at)?.lastUsedAt).toBe(at)
  expect(emergencyAccessAfterUse(null, before, at)).toBeNull()
  expect(emergencyAccessAfterUse(replaced, before, at)).toBeNull()
})
