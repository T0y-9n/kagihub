import { fromBase64Url, sha256, toBase64Url, utf8 } from './encoding'
import { isIdentityUuid } from './identityUuid'
import { verifyUseOnlyDeviceSignature } from './useOnlyRecipientTrust'
import type { VaultRotationDestination, VaultRotationEnvelope } from './vaultRotationEnvelope'
import { canonicalJson, verifySyncRevision } from './syncRevision'
import type { VaultEnvelope } from './types'

type RotationChange = readonly [previous: number, current: number, ciphertextHash: string]
type RotationDelivery = readonly [userId: string, deviceId: string, generation: number, envelopeHash: string]

export interface VaultRotationRecord {
  operationId: string
  organizationId: string
  signer: { deviceId: string; keyId: string; generation: number }
  management: RotationChange | null
  trust: RotationChange | null
  spaces: Array<{
    spaceId: string
    body: RotationChange
    deliveries: RotationDelivery[]
    excludedDeviceIds: string[]
  }>
}

export type TrustedVaultRotationSigner = VaultRotationRecord['signer'] & { publicKey: string }

export interface VerifiedOwnerRotationSigner extends TrustedVaultRotationSigner {
  organizationId: string
  ownerUserId: string
}

export function assertOwnerRotationSigner(
  value: VerifiedOwnerRotationSigner,
  identity: Pick<VerifiedOwnerRotationSigner, 'organizationId' | 'ownerUserId'>,
): void {
  if (!value || value.organizationId !== identity.organizationId || value.ownerUserId !== identity.ownerUserId ||
      !isIdentityUuid(value.organizationId) || !isIdentityUuid(value.ownerUserId) ||
      !isIdentityUuid(value.deviceId) || !isIdentityUuid(value.keyId) ||
      !Number.isSafeInteger(value.generation) || value.generation < 1 ||
      typeof value.publicKey !== 'string' || !/^[A-Za-z0-9_-]{43}$/u.test(value.publicKey)) {
    throw new Error('VAULT_ROTATION_OWNER_SIGNER_UNVERIFIED')
  }
  const raw = fromBase64Url(value.publicKey)
  if (raw.length !== 32 || toBase64Url(raw) !== value.publicKey) {
    throw new Error('VAULT_ROTATION_OWNER_SIGNER_UNVERIFIED')
  }
}

export function sameVaultRotationSigner(left: TrustedVaultRotationSigner, right: TrustedVaultRotationSigner): boolean {
  return left.deviceId === right.deviceId && left.keyId === right.keyId &&
    left.generation === right.generation && left.publicKey === right.publicKey
}
export async function vaultRotationHash(bytes: Uint8Array): Promise<string> {
  return toBase64Url(await sha256(bytes))
}

export function vaultRotationBodyHash(encryptedBody: VaultEnvelope): Promise<string> {
  return vaultRotationHash(utf8(canonicalJson(encryptedBody)))
}

export async function vaultRotationEnvelopeHash(envelope: VaultRotationEnvelope): Promise<string> {
  return vaultRotationHash(utf8(JSON.stringify([
    envelope.senderPublicKey, envelope.salt, envelope.iv, envelope.ciphertext,
  ])))
}

function compareText(left: string, right: string): number {
  return left < right ? -1 : left > right ? 1 : 0
}

export function vaultRotationRecordBytes(record: VaultRotationRecord): Uint8Array {
  const { operationId, organizationId, signer, spaces, management, trust } = record
  const orderedSpaces = [...spaces].sort((left, right) => compareText(left.spaceId, right.spaceId))
  return utf8(JSON.stringify([
    'key-vault/vault-rotation-record/v1', operationId, organizationId,
    [signer.deviceId, signer.keyId, signer.generation], management, trust,
    orderedSpaces.map(space => [
      space.spaceId, space.body,
      [...space.deliveries].sort((left, right) => compareText(left[1], right[1])),
      [...space.excludedDeviceIds].sort(compareText),
    ]),
  ]))
}

/** The signer must come from the trusted Owner authorization for this rotation, never from the record itself. */
export async function receiveVaultRotationKey(
  destination: VaultRotationDestination,
  envelope: VaultRotationEnvelope,
  encryptedBody: VaultEnvelope,
  signed: { record: VaultRotationRecord; signature: string },
  trustedSigner: TrustedVaultRotationSigner,
  open: (envelope: VaultRotationEnvelope, destination: VaultRotationDestination) => Promise<Uint8Array>,
): Promise<Uint8Array> {
  const record = structuredClone(signed.record)
  const body = structuredClone(encryptedBody)
  const signature = signed.signature
  const expected = { ...destination }
  const delivery = { ...envelope }
  const signer = { ...trustedSigner }
  const reject = () => new Error('Vault rotation record does not authenticate this delivery')
  if (body.spaceId !== expected.spaceId || record.organizationId !== expected.organizationId || !isIdentityUuid(record.operationId) ||
      record.signer.deviceId !== signer.deviceId || record.signer.keyId !== signer.keyId ||
      record.signer.generation !== signer.generation) throw reject()

  const spaces = record.spaces.filter(space => space.spaceId === expected.spaceId)
  const space = spaces[0]
  if (spaces.length !== 1 || !space || space.body[1] !== expected.revision ||
      space.body[0] !== expected.revision - 1 || space.excludedDeviceIds.includes(expected.deviceId)) throw reject()
  const deliveries = space.deliveries.filter(item => item[1] === expected.deviceId)
  const entry = deliveries[0]
  if (deliveries.length !== 1 || !entry || entry[0] !== expected.userId ||
      entry[2] !== expected.recipientGeneration) throw reject()

  const [signatureValid, bodyHash, envelopeHash] = await Promise.all([
    verifyUseOnlyDeviceSignature(signer.publicKey, vaultRotationRecordBytes(record), signature),
    vaultRotationBodyHash(body),
    vaultRotationEnvelopeHash(delivery),
  ])
  if (!signatureValid || bodyHash !== space.body[2] || envelopeHash !== entry[3]) throw reject()
  const dek = await open(delivery, expected)
  try {
    if (!await verifySyncRevision(dek, body, expected.revision)) throw reject()
    return dek
  } catch (error) {
    dek.fill(0)
    throw error
  }
}
