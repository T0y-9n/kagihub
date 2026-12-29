import { describe, expect, it } from 'vitest'
import { base32Encode, decodeQrMatrix, encodeQr, toBase64Url } from '../core'
import { parseDevicePairingInvitation, parseDevicePairingQr } from './pairingInvitation'

const valid = {
  format: 'key-vault-device-pairing', version: 3,
  syncBaseUrl: 'https://vault.example.test/api/',
  pairingId: '10000000-0000-4000-8000-000000000001', pairingCode: 'A'.repeat(43),
  organizationId: '20000000-0000-4000-8000-000000000002',
  userId: '30000000-0000-4000-8000-000000000003',
  senderPublicKey: toBase64Url(Uint8Array.of(4, ...new Uint8Array(64))), role: 'owner',
  mode: 'new-device', targetDeviceId: null,
  expiresAt: '2026-08-14T12:30:00.000Z',
} as const

describe('device pairing invitation package', () => {
  it('contains only the sync URL and one-time pairing identifiers', () => {
    expect(parseDevicePairingInvitation(valid)).toEqual({ ...valid, syncBaseUrl: 'https://vault.example.test/api' })
  })

  it('round-trips the exact device-pairing package through the displayed QR symbol', () => {
    const secret = new Uint8Array(16).fill(42)
    const encoded = encodeQr(JSON.stringify({ invitation: valid, inviteCode: base32Encode(secret) }), { errorCorrection: 'M' })
    const decoded = decodeQrMatrix(encoded.modules)
    expect(parseDevicePairingQr(decoded.text)).toEqual({
      invitation: { ...valid, syncBaseUrl: 'https://vault.example.test/api' }, secret,
    })
    expect(() => parseDevicePairingQr('{')).toThrow(/追加端末のQR/u)
    expect(() => parseDevicePairingInvitation({ ...valid, version: 2 })).toThrow(/形式/u)
  })

  it('only accepts recovery invitations for a new staff device', () => {
    const recovery = { ...valid, role: 'member', recovery: true }
    expect(parseDevicePairingInvitation(recovery)).toMatchObject({ role: 'member', recovery: true })
    expect(() => parseDevicePairingInvitation({ ...recovery, role: 'owner' })).toThrow()
    expect(() => parseDevicePairingInvitation({ ...recovery, recovery: false })).toThrow()
    expect(() => parseDevicePairingInvitation({ ...recovery, mode: 'reconnect-current',
      targetDeviceId: '40000000-0000-4000-8000-000000000004' })).toThrow()
  })

  it('binds a reconnect package to exactly one registered device ID', () => {
    const targetDeviceId = '40000000-0000-4000-8000-000000000004'
    expect(parseDevicePairingInvitation({ ...valid, mode: 'reconnect-current', targetDeviceId }))
      .toMatchObject({ mode: 'reconnect-current', targetDeviceId })
    expect(() => parseDevicePairingInvitation({ ...valid, mode: 'reconnect-current', targetDeviceId: null })).toThrow(/形式/u)
    expect(() => parseDevicePairingInvitation({ ...valid, mode: 'new-device', targetDeviceId })).toThrow(/形式/u)
  })

  it.each(['deviceToken', 'password', 'keyFile', 'dek', 'wrappedManagementKey', 'envelope'])(
    'rejects forbidden field %s',
    (field) => expect(() => parseDevicePairingInvitation({ ...valid, [field]: 'must-not-be-in-package' })).toThrow(/許可されていない/u),
  )

  it('rejects HTTP, credentials, malformed IDs, and short pairing codes', () => {
    expect(() => parseDevicePairingInvitation({ ...valid, syncBaseUrl: 'http://vault.example.test' })).toThrow(/HTTPS/u)
    expect(() => parseDevicePairingInvitation({ ...valid, syncBaseUrl: 'https://user:pass@vault.example.test' })).toThrow(/同期URL/u)
    expect(() => parseDevicePairingInvitation({ ...valid, pairingId: 'not-a-uuid' })).toThrow(/形式/u)
    expect(() => parseDevicePairingInvitation({ ...valid, pairingCode: 'short' })).toThrow(/形式/u)
    expect(() => parseDevicePairingInvitation({ ...valid, expiresAt: 'not-a-date' })).toThrow(/形式/u)
  })
})
