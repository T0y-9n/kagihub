import { concatBytes, decodeUtf8, fromBase64Url, randomBytes, toBase64Url, utf8 } from './encoding'
import { CLOCK_SKEW_ALLOWANCE_MS, type PairingKeyPair } from './pairing'

import { transferTranscriptDigest, verifyTransferConfirmation, type TransferTranscript } from './transferAuthentication'

const INFO = utf8('Key Vault owner transfer key v2\0')
const FORMAT = 'key-vault-owner-transfer'
const ALGORITHM = 'ECDH-P256+HKDF-SHA256+AES-256-GCM'

export interface OwnerTransferBundleV1 {
  format: 'key-vault-owner-transfer-plaintext'
  version: 1
  organizationId: string
  oldOwnerUserId: string
  targetUserId: string
  organizationManagementKey: string
  issuedAt: string
  expiresAt: string
}

export interface EncryptedOwnerTransferBundleV2 {
  format: 'key-vault-owner-transfer'
  version: 2
  algorithm: 'ECDH-P256+HKDF-SHA256+AES-256-GCM'
  senderPublicKey: string
  recipientPublicKey: string
  salt: string
  iv: string
  ciphertext: string
}

function canonical(value: string, exact: number): Uint8Array {
  const decoded = fromBase64Url(value)
  if (decoded.length !== exact || toBase64Url(decoded) !== value) throw new Error('Owner transfer data is invalid')
  return decoded
}

async function publicKey(value: string): Promise<CryptoKey> {
  const raw = canonical(value, 65)
  if (raw[0] !== 4) throw new Error('Owner transfer public key is invalid')
  return crypto.subtle.importKey('raw', raw as BufferSource, { name: 'ECDH', namedCurve: 'P-256' }, false, [])
}

async function deriveKey(privateKey: CryptoKey, otherPublicKey: string, context: Uint8Array,
  salt: Uint8Array): Promise<CryptoKey> {
  const shared = new Uint8Array(await crypto.subtle.deriveBits(
    { name: 'ECDH', public: await publicKey(otherPublicKey) }, privateKey, 256,
  ))
  try {
    const material = await crypto.subtle.importKey('raw', shared as BufferSource, 'HKDF', false, ['deriveKey'])
    return crypto.subtle.deriveKey({ name: 'HKDF', hash: 'SHA-256', salt: salt as BufferSource,
      info: concatBytes(INFO, context) as BufferSource }, material,
    { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt'])
  } finally { shared.fill(0) }
}

export function validateOwnerTransferBundle(value: unknown): asserts value is OwnerTransferBundleV1 {
  if (!value || typeof value !== 'object' || Array.isArray(value)) throw new Error('Owner transfer bundle is invalid')
  const item = value as OwnerTransferBundleV1
  const allowed = new Set(['format', 'version', 'organizationId', 'oldOwnerUserId', 'targetUserId',
    'organizationManagementKey', 'issuedAt', 'expiresAt'])
  if (Object.keys(item).some((key) => !allowed.has(key)) || item.format !== 'key-vault-owner-transfer-plaintext' ||
      item.version !== 1 || ![item.organizationId, item.oldOwnerUserId, item.targetUserId].every((text) => typeof text === 'string' && text)) {
    throw new Error('Owner transfer bundle is invalid')
  }
  canonical(item.organizationManagementKey, 32)
  const issued = Date.parse(item.issuedAt); const expires = Date.parse(item.expiresAt)
  if (!Number.isFinite(issued) || !Number.isFinite(expires) || expires <= issued || expires - issued > 15 * 60_000 + CLOCK_SKEW_ALLOWANCE_MS) {
    throw new Error('Owner transfer expiry is invalid')
  }
}

async function sealOwnerBundle(bundle: OwnerTransferBundleV1, sender: PairingKeyPair, recipientPublicKey: string,
  context: Uint8Array): Promise<EncryptedOwnerTransferBundleV2> {
  validateOwnerTransferBundle(bundle)
  await publicKey(sender.publicKey); await publicKey(recipientPublicKey)
  const salt = randomBytes(32); const iv = randomBytes(12); const plaintext = utf8(JSON.stringify(bundle))
  try {
    const ciphertext = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv: iv as BufferSource,
      additionalData: context as BufferSource },
    await deriveKey(sender.privateKey, recipientPublicKey, context, salt),
    plaintext as BufferSource))
    return { format: FORMAT, version: 2, algorithm: ALGORITHM, senderPublicKey: sender.publicKey,
      recipientPublicKey, salt: toBase64Url(salt), iv: toBase64Url(iv), ciphertext: toBase64Url(ciphertext) }
  } finally { plaintext.fill(0) }
}

async function openOwnerBundle(envelope: Omit<EncryptedOwnerTransferBundleV2, 'version'>,
  recipient: PairingKeyPair, context: Uint8Array): Promise<OwnerTransferBundleV1> {
  let plaintext: Uint8Array | undefined
  try {
    if (envelope.format !== FORMAT || envelope.algorithm !== ALGORITHM ||
        envelope.recipientPublicKey !== recipient.publicKey) throw new Error('Unsupported owner transfer envelope')
    const salt = canonical(envelope.salt, 32); const iv = canonical(envelope.iv, 12)
    plaintext = new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: iv as BufferSource,
      additionalData: context as BufferSource },
    await deriveKey(recipient.privateKey, envelope.senderPublicKey, context, salt), fromBase64Url(envelope.ciphertext) as BufferSource))
    const bundle = JSON.parse(decodeUtf8(plaintext)) as unknown
    validateOwnerTransferBundle(bundle)
    if (Date.parse(bundle.expiresAt) <= Date.now()) throw new Error('Expired owner transfer bundle')
    return bundle
  } catch { throw new Error('Owner transfer bundle could not be decrypted or was modified') }
  finally { plaintext?.fill(0) }
}

function assertOwnerBundleIdentity(bundle: OwnerTransferBundleV1, transcript: TransferTranscript): void {
  if (bundle.organizationId !== transcript.organizationId || bundle.oldOwnerUserId !== transcript.sender.userId ||
      bundle.targetUserId !== transcript.recipient.userId || Date.parse(bundle.expiresAt) !== transcript.expiresAt) {
    throw new Error('Owner transfer bundle does not match the confirmed transaction')
  }
}

export async function encryptConfirmedOwnerTransferBundle(
  bundle: OwnerTransferBundleV1,
  sender: PairingKeyPair,
  transcript: TransferTranscript,
  secret: Uint8Array,
  recipientConfirmation: string,
): Promise<EncryptedOwnerTransferBundleV2> {
  const expected = structuredClone(transcript)
  if (expected.purpose !== 'owner-transfer' || expected.sender.role !== 'owner' ||
      expected.recipient.role !== 'new-owner' || sender.publicKey !== expected.sender.publicKey ||
      !await verifyTransferConfirmation(secret, 'recipient', expected, recipientConfirmation)) {
    throw new Error('Owner transfer recipient confirmation failed')
  }
  assertOwnerBundleIdentity(bundle, expected)
  const context = await transferTranscriptDigest(expected)
  return sealOwnerBundle(bundle, sender, expected.recipient.publicKey, context)
}

export async function decryptConfirmedOwnerTransferBundle(
  envelope: Omit<EncryptedOwnerTransferBundleV2, 'version'> & { version: number },
  recipient: PairingKeyPair,
  transcript: TransferTranscript,
  secret: Uint8Array,
  senderConfirmation: string,
): Promise<OwnerTransferBundleV1> {
  const expected = structuredClone(transcript)
  if (envelope.version !== 2 || expected.purpose !== 'owner-transfer' || expected.sender.role !== 'owner' ||
      expected.recipient.role !== 'new-owner' || envelope.senderPublicKey !== expected.sender.publicKey ||
      envelope.recipientPublicKey !== expected.recipient.publicKey || recipient.publicKey !== expected.recipient.publicKey ||
      !await verifyTransferConfirmation(secret, 'sender', expected, senderConfirmation)) {
    throw new Error('Owner transfer bundle could not be decrypted or was modified')
  }
  const bundle = await openOwnerBundle(envelope, recipient, await transferTranscriptDigest(expected))
  assertOwnerBundleIdentity(bundle, expected)
  return bundle
}
