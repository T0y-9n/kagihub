import { describe, expect, it } from 'vitest'
import { inspectStaffProvisioningInvitation, parseStaffProvisioningInvitation } from './staffProvisioning'

const valid = {
  format: 'key-vault-staff-invitation', version: 2,
  syncBaseUrl: 'https://vault.example.test/api/',
  organizationId: '10000000-0000-4000-8000-000000000001',
  userId: '20000000-0000-4000-8000-000000000002',
  invitationId: '30000000-0000-4000-8000-000000000003',
  invitationCode: 'A'.repeat(43), expiresAt: '2026-08-14T16:00:00.000Z',
  ownerUserId: '40000000-0000-4000-8000-000000000004',
  ownerPublicKey: 'B' + 'A'.repeat(86),
  role: 'member',
}

describe('staff provisioning invitation package', () => {
  it('normalizes the package with ownership and public key bound to the invitation', () => {
    expect(parseStaffProvisioningInvitation(valid)).toEqual({
      ...valid, syncBaseUrl: 'https://vault.example.test/api',
    })
  })

  it('rejects version 1 and a malformed owner key', () => {
    expect(() => parseStaffProvisioningInvitation({ ...valid, version: 1 })).toThrow(/形式/u)
    expect(() => parseStaffProvisioningInvitation({ ...valid, ownerPublicKey: 'not-a-point' })).toThrow(/形式/u)
  })

  it.each(['password', 'keyFile', 'deviceToken', 'provisioningToken', 'dek', 'omk', 'envelope', 'email', 'displayName'])(
    'rejects forbidden field %s',
    (field) => expect(() => parseStaffProvisioningInvitation({ ...valid, [field]: 'secret' })).toThrow(/形式/u),
  )

  it.each([
    ['https://vault.example.test:8443/team/api', false],
    ['http://localhost:8080/api', false],
    ['http://127.0.0.1:8080/api', false],
    ['http://vault.example.test:8080/team/api', true],
  ] as const)('displays %s with an accurate transport warning', (syncBaseUrl, insecure) => {
    expect(inspectStaffProvisioningInvitation({ ...valid, syncBaseUrl })).toMatchObject({
      invitation: { syncBaseUrl }, insecure,
    })
    if (insecure) expect(() => parseStaffProvisioningInvitation({ ...valid, syncBaseUrl })).toThrow(/同期URL/u)
  })

  it('rejects expired, HTTP, credentialed, and malformed packages', () => {
    expect(() => parseStaffProvisioningInvitation({ ...valid, expiresAt: 'not-a-date' })).toThrow(/形式/u)
    expect(() => parseStaffProvisioningInvitation({ ...valid, syncBaseUrl: 'http://vault.example.test' })).toThrow(/同期URL/u)
    expect(() => parseStaffProvisioningInvitation({ ...valid, syncBaseUrl: 'https://u:p@vault.example.test' })).toThrow(/同期URL/u)
    expect(() => parseStaffProvisioningInvitation({ ...valid, invitationId: 'invalid' })).toThrow(/形式/u)
  })
})
