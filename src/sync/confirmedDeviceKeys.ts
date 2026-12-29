import { resolveUseOnlyDeviceChains } from '../core/useOnlyDeviceCertificate'
import type { VerifiedOwnerRotationSigner } from '../core/vaultRotationRecord'
import type { VaultSession } from '../storage/vaultPersistence'
import { readDeviceCertificates, readTrustedRecipientDevices } from './useOnlySync'
import type { VaultSyncConfig } from './vaultSync'

/** Signing keys traced to something this device verified itself. A server answer alone never adds an entry. */
export type ConfirmedDeviceKeys = ReadonlyMap<string, { userId: string; signingPublicKey: string }>

export interface ListedDeviceKey {
  userId: string
  deviceId: string
  signingKeyId: string
  signingPublicKey: string
}

type TrustConfig = Pick<VaultSyncConfig, 'ownerRotationSigner' | 'ownerRevocationTrust' | 'staffRevocationPins'>

interface RotationRecipient {
  userId: string
  deviceId: string
  recipientKey: { claim: { signingKeyId: string }; signingPublicKey: string } | null
}

/** Devices without a recipient key are left out: they receive nothing yet. */
export function listedRotationDevices(spaces: readonly { devices: readonly RotationRecipient[] }[]): ListedDeviceKey[] {
  return spaces.flatMap(({ devices }) => devices.flatMap(({ userId, deviceId, recipientKey }) => recipientKey
    ? [{ userId, deviceId, signingKeyId: recipientKey.claim.signingKeyId, signingPublicKey: recipientKey.signingPublicKey }]
    : []))
}

export function isConfirmedDevice(
  confirmed: ConfirmedDeviceKeys, device: Pick<ListedDeviceKey, 'userId' | 'deviceId' | 'signingPublicKey'>,
): boolean {
  const known = confirmed.get(device.deviceId)
  return known !== undefined && known.userId === device.userId && known.signingPublicKey === device.signingPublicKey
}

/** The keys this device already holds: comparison pins, the owner-signed history, and the compared owner key. */
export function locallyConfirmedDeviceKeys(config: TrustConfig): Map<string, { userId: string; signingPublicKey: string }> {
  const { ownerRotationSigner: signer, ownerRevocationTrust: trust, staffRevocationPins: pins } = config
  const confirmed = new Map<string, { userId: string; signingPublicKey: string }>()
  for (const [deviceId, { userId, publicKey }] of Object.entries(pins ?? {})) {
    confirmed.set(deviceId, { userId, signingPublicKey: publicKey })
  }
  for (const { deviceId, userId, publicKey } of Object.values(trust?.staff ?? {})) {
    confirmed.set(deviceId, { userId, signingPublicKey: publicKey })
  }
  if (signer) confirmed.set(signer.deviceId, { userId: signer.ownerUserId, signingPublicKey: signer.publicKey })
  // A pin or a certificate must not bring back a device that the signed history revoked.
  for (const deviceId of trust?.revokedDeviceIds ?? []) confirmed.delete(deviceId)
  return confirmed
}

/** Follows device certificates from the keys held here to the listed devices of the same user. Owner only. */
export async function confirmDeviceKeys(
  session: VaultSession, config: TrustConfig, listed: readonly ListedDeviceKey[], signal: AbortSignal,
): Promise<ConfirmedDeviceKeys> {
  const { organizationId, userId: ownerUserId } = session.identity
  const confirmed = locallyConfirmedDeviceKeys(config)
  const revokedDevices = new Set(config.ownerRevocationTrust?.revokedDeviceIds)
  const add = (devices: readonly { userId: string; deviceId: string; signingPublicKey: string }[]) => {
    for (const { deviceId, userId, signingPublicKey } of devices) {
      if (!revokedDevices.has(deviceId) && !confirmed.has(deviceId)) confirmed.set(deviceId, { userId, signingPublicKey })
    }
  }
  for (const userId of new Set(listed.map((device) => device.userId))) {
    const devices = listed.filter((device) => device.userId === userId)
    const complete = () => devices.every((device) => isConfirmedDevice(confirmed, device))
    if (complete()) continue
    signal.throwIfAborted()
    if (userId !== ownerUserId) {
      add((await readTrustedRecipientDevices(session, userId))?.devices ?? [])
      if (complete()) continue
    }
    const roots = [...confirmed].filter(([, known]) => known.userId === userId).map(([deviceId, { signingPublicKey }]) =>
      ({ organizationId, userId, deviceId, signingGeneration: 1, signingPublicKey }))
    if (roots.length === 0) continue
    const { certificates, revokedDeviceIds } = await readDeviceCertificates(session, userId, signal)
    const state = new Map([...revokedDevices, ...revokedDeviceIds].map((deviceId) =>
      [deviceId, { minimumSigningGeneration: 1, revoked: true }]))
    add(await resolveUseOnlyDeviceChains(roots, certificates, state))
  }
  return withoutRevokedKeys(confirmed, config, listed)
}

/** A successor holds no owner session yet: only the compared successor key and the owner-signed history count. */
export function confirmedDeviceKeysForSuccessor(
  config: TrustConfig, successor: VerifiedOwnerRotationSigner, formerOwnerUserId: string, listed: readonly ListedDeviceKey[],
): ConfirmedDeviceKeys {
  const confirmed = locallyConfirmedDeviceKeys(config)
  for (const [deviceId, { userId }] of confirmed) if (userId === formerOwnerUserId) confirmed.delete(deviceId)
  confirmed.set(successor.deviceId, { userId: successor.ownerUserId, signingPublicKey: successor.publicKey })
  return withoutRevokedKeys(confirmed, config, listed)
}

function withoutRevokedKeys(
  confirmed: Map<string, { userId: string; signingPublicKey: string }>, config: TrustConfig, listed: readonly ListedDeviceKey[],
): ConfirmedDeviceKeys {
  const revoked = new Set(config.ownerRevocationTrust?.revokedSigningKeyIds)
  for (const { deviceId, signingKeyId } of listed) if (revoked.has(signingKeyId)) confirmed.delete(deviceId)
  return confirmed
}
