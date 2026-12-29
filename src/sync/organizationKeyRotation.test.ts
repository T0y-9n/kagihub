import { describe, expect, it } from 'vitest'
import { randomBytes } from '../core'
import type { ConfirmedDeviceKeys } from './confirmedDeviceKeys'
import { prepareOrganizationKeyRotation, prepareStaffSharedKeyRotation } from './organizationKeyRotation'
import { managementWrap, rotationDevice, rotationSpace, type RotationTestDevice } from './rotationFixture.testkit'

const confirmed = (...devices: RotationTestDevice[]): ConfirmedDeviceKeys =>
  new Map(devices.map(({ deviceId, userId, signingPublicKey }) => [deviceId, { userId, signingPublicKey }]))

async function fixture() {
  const organizationId = crypto.randomUUID()
  const ownerUserId = crypto.randomUUID()
  const owner = await rotationDevice(organizationId, ownerUserId)
  const staff = await rotationDevice(organizationId, crypto.randomUUID())
  const userKek = randomBytes(32)
  const managementKey = randomBytes(32)
  const base = {
    operationId: crypto.randomUUID(), organizationId, ownerUserId, signal: new AbortController().signal,
    signer: { deviceId: owner.deviceId, keyId: owner.recipientKey.claim.signingKeyId, generation: 1 },
    management: await managementWrap(managementKey, userKek, ownerUserId, organizationId),
  }
  const space = (kind: 'shared' | 'personal', ...devices: RotationTestDevice[]) =>
    rotationSpace({ organizationId, ownerUserId, userKek, managementKey, kind, devices })
  const shared = async (confirmedDevices: ConfirmedDeviceKeys, ...devices: RotationTestDevice[]) =>
    prepareStaffSharedKeyRotation({ ...base, spaces: [await space('shared', ...devices)], userKek,
      ownerPersonalDek: randomBytes(32), confirmedDevices })
  const organization = async (confirmedDevices: ConfirmedDeviceKeys, ...devices: RotationTestDevice[]) => {
    const spaces = [await space('shared', ...devices), await space('personal', owner)]
    return prepareOrganizationKeyRotation({ ...base, spaces, oldUserKek: userKek, nextUserKek: userKek,
      nextKdf: spaces[0]!.envelope.kdf, confirmedDevices })
  }
  return { organizationId, owner, staff, shared, organization }
}

describe('vault key rotation recipients', () => {
  it('seals the new shared key to every confirmed device', async () => {
    const { owner, staff, shared } = await fixture()
    const { spaces } = await shared(confirmed(owner, staff), owner, staff)
    expect(spaces[0]!.deliveries.map(({ deviceId }) => deviceId).sort()).toEqual([owner.deviceId, staff.deviceId].sort())
  })

  it('refuses a self-signed device the server added, for both kinds of rotation', async () => {
    const { organizationId, owner, staff, shared, organization } = await fixture()
    const added = await rotationDevice(organizationId, staff.userId)
    await expect(shared(confirmed(owner, staff), owner, staff, added)).rejects.toThrow('VAULT_ROTATION_RECIPIENT_UNVERIFIED')
    await expect(organization(confirmed(owner, staff), owner, staff, added)).rejects.toThrow('VAULT_ROTATION_RECIPIENT_UNVERIFIED')
  })

  it('refuses a confirmed device id presented with another signing key', async () => {
    const { organizationId, owner, staff, shared } = await fixture()
    const replaced = await rotationDevice(organizationId, staff.userId, staff.deviceId)
    await expect(shared(confirmed(owner, staff), owner, replaced)).rejects.toThrow('VAULT_ROTATION_RECIPIENT_UNVERIFIED')
  })

  it('refuses a confirmed device listed under another user', async () => {
    const { organizationId, owner, staff, shared } = await fixture()
    const other = new Map([...confirmed(owner), [staff.deviceId,
      { userId: crypto.randomUUID(), signingPublicKey: staff.signingPublicKey }] as const])
    expect(organizationId).toBe(staff.recipientKey.claim.organizationId)
    await expect(shared(other, owner, staff)).rejects.toThrow('VAULT_ROTATION_RECIPIENT_UNVERIFIED')
  })
})
