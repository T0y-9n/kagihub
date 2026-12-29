import { describe, expect, it } from 'vitest'
import { confirmedDeviceKeysForSuccessor, isConfirmedDevice, locallyConfirmedDeviceKeys } from './confirmedDeviceKeys'
import { rotationDevice, type RotationTestDevice } from './rotationFixture.testkit'

type Config = Parameters<typeof locallyConfirmedDeviceKeys>[0]

const organizationId = crypto.randomUUID()
const ownerUserId = crypto.randomUUID()
const staffUserId = crypto.randomUUID()

const listed = ({ userId, deviceId, signingPublicKey, recipientKey }: RotationTestDevice) =>
  ({ userId, deviceId, signingPublicKey, signingKeyId: recipientKey.claim.signingKeyId })
const signer = (device: RotationTestDevice) => ({
  organizationId, ownerUserId: device.userId, deviceId: device.deviceId, keyId: device.recipientKey.claim.signingKeyId,
  publicKey: device.signingPublicKey, generation: 1,
})
const pins = (...devices: RotationTestDevice[]): Config['staffRevocationPins'] => Object.fromEntries(devices.map((device) =>
  [device.deviceId, { userId: device.userId, role: 'member' as const, publicKey: device.signingPublicKey }]))
const history = (owner: RotationTestDevice, revoked: { devices?: string[]; keys?: string[] } = {}): Config['ownerRevocationTrust'] => ({
  owner: { userId: owner.userId, deviceId: owner.deviceId, signingKeyId: owner.recipientKey.claim.signingKeyId, publicKey: owner.signingPublicKey },
  staff: {}, revokedDeviceIds: revoked.devices ?? [], revokedSigningKeyIds: revoked.keys ?? [],
} as unknown as Config['ownerRevocationTrust'])

describe('signing keys confirmed by this device', () => {
  it('accepts the owner key and a compared device, only with the same user and key', async () => {
    const owner = await rotationDevice(organizationId, ownerUserId)
    const staff = await rotationDevice(organizationId, staffUserId)
    const replaced = await rotationDevice(organizationId, staffUserId, staff.deviceId)
    const confirmed = locallyConfirmedDeviceKeys({ ownerRotationSigner: signer(owner), staffRevocationPins: pins(staff) })
    expect([owner, staff].every((device) => isConfirmedDevice(confirmed, device))).toBe(true)
    expect(isConfirmedDevice(confirmed, replaced)).toBe(false)
    expect(isConfirmedDevice(confirmed, { ...staff, userId: ownerUserId })).toBe(false)
  })

  it('does not let a stored comparison bring back a revoked device', async () => {
    const owner = await rotationDevice(organizationId, ownerUserId)
    const staff = await rotationDevice(organizationId, staffUserId)
    const confirmed = locallyConfirmedDeviceKeys({
      ownerRevocationTrust: history(owner, { devices: [staff.deviceId] }), staffRevocationPins: pins(staff) })
    expect(isConfirmedDevice(confirmed, staff)).toBe(false)
  })

  it('gives a successor its own compared key and staff, but not the former owner or a revoked key', async () => {
    const formerOwner = await rotationDevice(organizationId, ownerUserId)
    const successor = await rotationDevice(organizationId, staffUserId)
    const colleague = await rotationDevice(organizationId, crypto.randomUUID())
    const revoked = await rotationDevice(organizationId, crypto.randomUUID())
    const confirmed = confirmedDeviceKeysForSuccessor({
      ownerRotationSigner: signer(formerOwner), staffRevocationPins: pins(colleague, revoked),
      ownerRevocationTrust: history(formerOwner, { keys: [revoked.recipientKey.claim.signingKeyId] }),
    }, signer(successor), ownerUserId, [formerOwner, successor, colleague, revoked].map(listed))
    expect([formerOwner, successor, colleague, revoked].map((device) => isConfirmedDevice(confirmed, device)))
      .toEqual([false, true, true, false])
  })
})
