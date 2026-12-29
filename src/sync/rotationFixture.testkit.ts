import { encryptVaultDocument, randomBytes, toBase64Url, wrapOrganizationManagementKey, wrapSpaceKey } from '../core'
import { withSyncRevision } from '../core/syncRevision'
import { useOnlyDeviceCertificateBytes, type UseOnlyDeviceCertificate } from '../core/useOnlyDeviceCertificate'
import { vaultRecipientKeyProofBytes, type VaultRecipientKeyClaim } from '../core/vaultRecipientKeyProof'

/** A device with real Ed25519 and P-256 keys whose recipient key it signed itself. */
export async function rotationDevice(organizationId: string, userId: string, deviceId: string = crypto.randomUUID()) {
  const signing = await crypto.subtle.generateKey('Ed25519', false, ['sign', 'verify']) as CryptoKeyPair
  const recipient = await crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, false, ['deriveBits']) as CryptoKeyPair
  const raw = async (key: CryptoKey) => toBase64Url(new Uint8Array(await crypto.subtle.exportKey('raw', key)))
  const sign = async (bytes: Uint8Array) =>
    toBase64Url(new Uint8Array(await crypto.subtle.sign('Ed25519', signing.privateKey, bytes as BufferSource)))
  const signingPublicKey = await raw(signing.publicKey)
  const claim: VaultRecipientKeyClaim = {
    organizationId, userId, deviceId, signingKeyId: crypto.randomUUID(), signingGeneration: 1, recipientGeneration: 1,
    recipientPublicKey: await raw(recipient.publicKey),
  }
  const signature = await sign(vaultRecipientKeyProofBytes(claim))
  return { userId, deviceId, signingPublicKey, sign, recipientKey: { claim, signingPublicKey, signature } }
}

export type RotationTestDevice = Awaited<ReturnType<typeof rotationDevice>>

/** The certificate an existing device signs when it approves another device of the same user. */
export async function pairedBy(issuer: RotationTestDevice, added: RotationTestDevice): Promise<UseOnlyDeviceCertificate> {
  const certificate = {
    organizationId: issuer.recipientKey.claim.organizationId, userId: added.userId, transferId: crypto.randomUUID(),
    issuerDeviceId: issuer.deviceId, issuerSigningGeneration: 1, deviceId: added.deviceId, signingGeneration: 1,
    signingPublicKey: added.signingPublicKey,
  }
  return { ...certificate, signature: await issuer.sign(useOnlyDeviceCertificateBytes(certificate)) }
}

/** What the server returns for a device: no local helpers, only the listed values. */
export function listedDevice({ userId, deviceId, recipientKey }: RotationTestDevice) {
  return { userId, deviceId, recipientKey }
}

/** A real encrypted Space plus the management wrap that opens it. */
export async function rotationSpace(input: {
  organizationId: string; ownerUserId: string; userKek: Uint8Array; managementKey: Uint8Array
  kind: 'shared' | 'personal'; devices: RotationTestDevice[]; spaceId?: string
}) {
  const { organizationId, ownerUserId, userKek, managementKey, kind } = input
  const spaceId = input.spaceId ?? crypto.randomUUID()
  const dek = randomBytes(32)
  const at = new Date().toISOString()
  const envelope = await withSyncRevision(dek, await encryptVaultDocument({
    schemaVersion: 1, vaultId: spaceId, spaceId, name: 'rotation', createdAt: at, updatedAt: at,
    entries: [], tombstones: [], changes: [], settings: {},
  }, dek, [
    await wrapSpaceKey(dek, managementKey, 'organization-management', organizationId, spaceId),
    await wrapSpaceKey(dek, userKek, 'user', ownerUserId, spaceId),
  ], {
    name: 'argon2id', salt: toBase64Url(randomBytes(16)), userKekSalt: toBase64Url(randomBytes(32)),
    memoryKiB: 65_536, iterations: 3, parallelism: 1,
  }, 2), 1)
  return { spaceId, kind, ownerUserId: kind === 'personal' ? ownerUserId : null, revision: 1, envelope,
    devices: input.devices.map(listedDevice), excludedDeviceIds: [] as string[] }
}

export function managementWrap(managementKey: Uint8Array, userKek: Uint8Array, ownerUserId: string, organizationId: string) {
  return wrapOrganizationManagementKey(managementKey, userKek, ownerUserId, organizationId)
}
