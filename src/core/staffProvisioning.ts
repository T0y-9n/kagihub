import { concatBytes, decodeUtf8, fromBase64Url, randomBytes, toBase64Url, utf8 } from './encoding'
import { CLOCK_SKEW_ALLOWANCE_MS, type PairingKeyPair } from './pairing'
import { verifySyncRevision } from './syncRevision'
import { transferTranscriptDigest, verifyTransferConfirmation, type TransferTranscript } from './transferAuthentication'
import type { VaultEnvelope, WrappedSpaceKey } from './types'
import { assertOwnerRotationSigner, type VerifiedOwnerRotationSigner } from './vaultRotationRecord'

const FORMAT = 'key-vault-staff-provisioning'
const ALGORITHM = 'ECDH-P256+HKDF-SHA256+AES-256-GCM'
const INFO = utf8('Key Vault staff provisioning key v1\0')

export interface OwnerStaffProvisioningBundleV1 {
  format: 'key-vault-staff-provisioning-plaintext'
  version: 1
  organizationId: string
  userId: string
  ownerUserId: string
  ownerRotationSigner?: VerifiedOwnerRotationSigner
  role: 'manager' | 'member'
  shared: { spaceId: string; revision: number; envelope: VaultEnvelope; dek: string }
  personal: { spaceId: string; vaultId: string; managementWrappedKey: WrappedSpaceKey; dek: string }
  issuedAt: string
  expiresAt: string
}

export interface EncryptedStaffProvisioningBundleV1 {
  format: 'key-vault-staff-provisioning'
  version: 1
  algorithm: 'ECDH-P256+HKDF-SHA256+AES-256-GCM'
  senderPublicKey: string
  recipientPublicKey: string
  salt: string
  iv: string
  ciphertext: string
}

export type EncryptedStaffProvisioningBundleV2 = Omit<EncryptedStaffProvisioningBundleV1, 'version'> & { version: 2 }

function canonical(value: string, exact: number): Uint8Array {
  const bytes = fromBase64Url(value)
  if (bytes.length !== exact || toBase64Url(bytes) !== value) throw new Error('Staff provisioning data is invalid')
  return bytes
}

async function publicKey(value: string): Promise<CryptoKey> {
  const raw = canonical(value, 65)
  if (raw[0] !== 4) throw new Error('Staff provisioning public key is invalid')
  return crypto.subtle.importKey('raw', raw as BufferSource, { name: 'ECDH', namedCurve: 'P-256' }, false, [])
}

function aad(invitationId: string, sender: string, recipient: string): Uint8Array {
  return utf8(`1\0${invitationId}\0${sender}\0${recipient}\0staff-provisioning`)
}

async function key(privateKey: CryptoKey, otherPublicKey: string, context: Uint8Array,
  salt: Uint8Array): Promise<CryptoKey> {
  const shared = new Uint8Array(await crypto.subtle.deriveBits(
    { name: 'ECDH', public: await publicKey(otherPublicKey) }, privateKey, 256,
  ))
  try {
    const material = await crypto.subtle.importKey('raw', shared as BufferSource, 'HKDF', false, ['deriveKey'])
    return crypto.subtle.deriveKey({
      name: 'HKDF', hash: 'SHA-256', salt: salt as BufferSource,
      info: concatBytes(INFO, context) as BufferSource,
    }, material, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt'])
  } finally { shared.fill(0) }
}

export function validateOwnerStaffProvisioningBundle(value: unknown): asserts value is OwnerStaffProvisioningBundleV1 {
  if (!value || typeof value !== 'object' || Array.isArray(value)) throw new Error('Staff provisioning bundle is invalid')
  const item = value as OwnerStaffProvisioningBundleV1
  const allowed = new Set(['format', 'version', 'organizationId', 'userId', 'ownerUserId', 'role', 'shared', 'personal', 'issuedAt', 'expiresAt', 'ownerRotationSigner'])
  if (Object.keys(item).some((name) => !allowed.has(name)) || item.format !== 'key-vault-staff-provisioning-plaintext' ||
      item.version !== 1 || (item.role !== 'manager' && item.role !== 'member')) throw new Error('Staff provisioning bundle is invalid')
  if (item.ownerRotationSigner !== undefined) assertOwnerRotationSigner(item.ownerRotationSigner, item)
  for (const text of [item.organizationId, item.userId, item.ownerUserId, item.shared?.spaceId,
    item.personal?.spaceId, item.personal?.vaultId]) if (typeof text !== 'string' || !text) throw new Error('Staff provisioning identity is invalid')
  if (!Number.isSafeInteger(item.shared.revision) || item.shared.revision < 1 || item.shared.envelope?.spaceId !== item.shared.spaceId ||
      item.shared.envelope.format !== 'key-vault-envelope' ||
      (item.shared.envelope.formatVersion !== 1 && item.shared.envelope.formatVersion !== 2)) throw new Error('Shared provisioning envelope is invalid')
  canonical(item.shared.dek, 32); canonical(item.personal.dek, 32)
  const management = item.personal.managementWrappedKey
  if (management?.recipientType !== 'organization-management' || management.recipientId !== item.organizationId || management.algorithm !== 'AES-GCM') {
    throw new Error('Personal management wrap is invalid')
  }
  canonical(management.iv, 12); canonical(management.ciphertext, 48)
  const issued = Date.parse(item.issuedAt); const expires = Date.parse(item.expiresAt)
  if (!Number.isFinite(issued) || !Number.isFinite(expires) || expires <= issued || expires - issued > 24 * 60 * 60_000 + CLOCK_SKEW_ALLOWANCE_MS) {
    throw new Error('Staff provisioning expiry is invalid')
  }
}

async function verifySharedProvisioningRevision(bundle: OwnerStaffProvisioningBundleV1): Promise<void> {
  const { envelope, revision, dek } = bundle.shared
  if (envelope.formatVersion !== 2) return
  const key = fromBase64Url(dek)
  try {
    if (!await verifySyncRevision(key, envelope, revision)) throw new Error('Shared provisioning revision is invalid')
  } finally {
    key.fill(0)
  }
}

export async function encryptOwnerStaffProvisioningBundle(bundle: OwnerStaffProvisioningBundleV1,
  invitationId: string, sender: PairingKeyPair, recipientPublicKey: string): Promise<EncryptedStaffProvisioningBundleV1> {
  const context = aad(invitationId, sender.publicKey, recipientPublicKey)
  return { ...await sealStaffBundle(bundle, sender, recipientPublicKey, context), version: 1 }
}

async function sealStaffBundle(bundle: OwnerStaffProvisioningBundleV1,
  sender: PairingKeyPair, recipientPublicKey: string, context: Uint8Array): Promise<Omit<EncryptedStaffProvisioningBundleV1, 'version'>> {
  validateOwnerStaffProvisioningBundle(bundle)
  await verifySharedProvisioningRevision(bundle)
  await publicKey(sender.publicKey); await publicKey(recipientPublicKey)
  const salt = randomBytes(32); const iv = randomBytes(12); const plaintext = utf8(JSON.stringify(bundle))
  try {
    const ciphertext = new Uint8Array(await crypto.subtle.encrypt({
      name: 'AES-GCM', iv: iv as BufferSource,
      additionalData: context as BufferSource,
    }, await key(sender.privateKey, recipientPublicKey, context, salt), plaintext as BufferSource))
    return { format: FORMAT, algorithm: ALGORITHM, senderPublicKey: sender.publicKey,
      recipientPublicKey, salt: toBase64Url(salt), iv: toBase64Url(iv), ciphertext: toBase64Url(ciphertext) }
  } finally { plaintext.fill(0) }
}

export async function decryptOwnerStaffProvisioningBundle(envelope: EncryptedStaffProvisioningBundleV1,
  invitationId: string, recipient: PairingKeyPair): Promise<OwnerStaffProvisioningBundleV1> {
  if (envelope.version !== 1) throw new Error('Staff provisioning bundle could not be decrypted or was modified')
  return openStaffBundle(envelope, recipient, aad(invitationId, envelope.senderPublicKey, envelope.recipientPublicKey))
}

async function openStaffBundle(envelope: EncryptedStaffProvisioningBundleV1 | EncryptedStaffProvisioningBundleV2,
  recipient: PairingKeyPair, context: Uint8Array): Promise<OwnerStaffProvisioningBundleV1> {
  let plaintext: Uint8Array | undefined
  try {
    if (envelope.format !== FORMAT || envelope.algorithm !== ALGORITHM ||
        envelope.recipientPublicKey !== recipient.publicKey) throw new Error('Unsupported staff provisioning envelope')
    const salt = canonical(envelope.salt, 32); const iv = canonical(envelope.iv, 12)
    const ciphertext = fromBase64Url(envelope.ciphertext)
    plaintext = new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: iv as BufferSource,
      additionalData: context as BufferSource },
    await key(recipient.privateKey, envelope.senderPublicKey, context, salt), ciphertext as BufferSource))
    const bundle = JSON.parse(decodeUtf8(plaintext)) as unknown
    validateOwnerStaffProvisioningBundle(bundle)
    await verifySharedProvisioningRevision(bundle)
    if (Date.parse(bundle.expiresAt) <= Date.now()) throw new Error('Expired staff provisioning bundle')
    return bundle
  } catch { throw new Error('Staff provisioning bundle could not be decrypted or was modified') }
  finally { plaintext?.fill(0) }
}

function assertStaffBundleIdentity(bundle: OwnerStaffProvisioningBundleV1, transcript: TransferTranscript): void {
  if (bundle.organizationId !== transcript.organizationId || bundle.ownerUserId !== transcript.sender.userId ||
      bundle.userId !== transcript.recipient.userId || bundle.role !== transcript.recipient.role ||
      Date.parse(bundle.expiresAt) !== transcript.expiresAt) {
    throw new Error('Staff provisioning bundle does not match the confirmed transaction')
  }
}

export async function encryptConfirmedStaffProvisioningBundle(
  bundle: OwnerStaffProvisioningBundleV1,
  sender: PairingKeyPair,
  transcript: TransferTranscript,
  secret: Uint8Array,
  recipientConfirmation: string,
): Promise<EncryptedStaffProvisioningBundleV2> {
  const expected = structuredClone(transcript)
  if (expected.purpose !== 'staff-provisioning' || expected.sender.role !== 'owner' ||
      sender.publicKey !== expected.sender.publicKey ||
      !await verifyTransferConfirmation(secret, 'recipient', expected, recipientConfirmation)) {
    throw new Error('Staff provisioning recipient confirmation failed')
  }
  const context = await transferTranscriptDigest(expected)
  assertStaffBundleIdentity(bundle, expected)
  return { ...await sealStaffBundle(bundle, sender, expected.recipient.publicKey, context), version: 2 }
}

export async function decryptConfirmedStaffProvisioningBundle(
  envelope: EncryptedStaffProvisioningBundleV1 | EncryptedStaffProvisioningBundleV2,
  recipient: PairingKeyPair,
  transcript: TransferTranscript,
  secret: Uint8Array,
  senderConfirmation: string,
): Promise<OwnerStaffProvisioningBundleV1> {
  const expected = structuredClone(transcript)
  if (envelope.version !== 2 || expected.purpose !== 'staff-provisioning' || expected.sender.role !== 'owner' ||
      envelope.senderPublicKey !== expected.sender.publicKey || recipient.publicKey !== expected.recipient.publicKey ||
      !await verifyTransferConfirmation(secret, 'sender', expected, senderConfirmation)) {
    throw new Error('Staff provisioning bundle could not be decrypted or was modified')
  }
  const bundle = await openStaffBundle(envelope, recipient, await transferTranscriptDigest(expected))
  assertStaffBundleIdentity(bundle, expected)
  return bundle
}
