import { concatBytes, decodeUtf8, fromBase64Url, randomBytes, sha256, toBase64Url, utf8 } from './encoding'
import { isSupportedKdfCost } from './crypto'
import { transferTranscriptDigest, verifyTransferConfirmation, type TransferTranscript } from './transferAuthentication'
import type { KdfParameters, KeyFileV1, PersonalRecoveryCredential, VaultEnvelope, WrappedSpaceKey } from './types'
import { assertOwnerRotationSigner, type VerifiedOwnerRotationSigner } from './vaultRotationRecord'
import { isIdentityUuid } from './identityUuid'
import type { RevocationHead } from './revocationHistory'
import type { VaultRotationEnvelope } from './vaultRotationEnvelope'

// The expiry comes from the server clock and the issue time from this device, so a device a little behind the
// server must still pass. The server enforces the expiry itself.
export const CLOCK_SKEW_ALLOWANCE_MS = 5 * 60_000

const TRANSFER_FORMAT = 'key-vault-device-transfer'
const TRANSFER_ALGORITHM = 'ECDH-P256+HKDF-SHA256+AES-256-GCM'
const TRANSFER_INFO_PREFIX = utf8('Key Vault device pairing key v1\0')
const FINGERPRINT_PREFIX = utf8('Key Vault device pairing fingerprint v1\0')
const TOKEN_PATTERN = /^[A-Za-z0-9_-]{43}$/u
const P256_PUBLIC_KEY_BYTES = 65

const FINGERPRINT_SYLLABLES = [
  'aka', 'ao', 'ki', 'midori', 'shiro', 'kuro', 'momo', 'sora',
  'umi', 'yama', 'kawa', 'hoshi', 'tsuki', 'hana', 'mori', 'kaze',
] as const

export interface PairingKeyPair {
  privateKey: CryptoKey
  publicKey: string
}

export interface DeviceTransferV1 {
  format: 'key-vault-device-transfer-plaintext'
  version: 1
  syncBaseUrl: string
  organizationId: string
  userId: string
  ownerUserId: string
  role: 'owner' | 'manager' | 'member'
  deviceId: string
  deviceToken: string
  spaces: {
    shared: { spaceId: string; revision: number; envelope: VaultEnvelope }
    personal: { spaceId: string; revision: number; envelope: VaultEnvelope }
  }
  wrappedManagementKey?: WrappedSpaceKey
  ownerRotationSigner?: VerifiedOwnerRotationSigner
  revocationHistoryHead?: RevocationHead
  revocationHistoryOrigin?: VerifiedOwnerRotationSigner
  recoverySharedKey?: VaultRotationEnvelope
  recoveryPersonal?: {
    credentialWrap: PersonalRecoveryCredential['userWrap']
    nextKeyWrap: WrappedSpaceKey
  }
  /**
   * The approving device's key file, sent only when the person chose to on the approving device after both
   * screens showed the same fingerprint phrase. It lets a phone open the vault with the vault password alone
   * instead of carrying the .kvkey over by hand. The whole transfer is encrypted to the new device's key.
   */
  keyFile?: KeyFileV1
  issuedAt: string
  expiresAt: string
}

interface EncryptedDeviceTransfer<Version extends 1 | 2> {
  format: 'key-vault-device-transfer'
  version: Version
  algorithm: 'ECDH-P256+HKDF-SHA256+AES-256-GCM'
  senderPublicKey: string
  recipientPublicKey: string
  salt: string
  iv: string
  ciphertext: string
}

export type EncryptedDeviceTransferV1 = EncryptedDeviceTransfer<1>
export type EncryptedDeviceTransferV2 = EncryptedDeviceTransfer<2>

export class DevicePairingCryptoError extends Error {
  constructor(message = 'Device pairing transfer could not be decrypted or was modified') {
    super(message)
    this.name = 'DevicePairingCryptoError'
  }
}

function assertP256PublicKey(value: string): Uint8Array {
  const bytes = fromBase64Url(value)
  if (bytes.length !== P256_PUBLIC_KEY_BYTES || bytes[0] !== 0x04) throw new Error('Pairing public key is invalid')
  return bytes
}

function assertCanonicalBytes(value: string, minimum: number, exact?: number): void {
  const bytes = fromBase64Url(value)
  if (bytes.length < minimum || (exact !== undefined && bytes.length !== exact) || toBase64Url(bytes) !== value) {
    throw new Error('Device transfer contains invalid encrypted data')
  }
}

function assertWrappedKey(value: WrappedSpaceKey): void {
  if (!value || (value.recipientType !== 'user' && value.recipientType !== 'organization-management') ||
      typeof value.recipientId !== 'string' || !value.recipientId || value.algorithm !== 'AES-GCM') {
    throw new Error('Device transfer contains an invalid wrapped key')
  }
  assertCanonicalBytes(value.iv, 12, 12)
  assertCanonicalBytes(value.ciphertext, 48, 48)
}

function assertTransferKdf(kdf: KdfParameters): void {
  if (kdf?.name !== 'argon2id' || !isSupportedKdfCost(kdf.memoryKiB, kdf.iterations, kdf.parallelism)) {
    throw new Error('Transferred Space is invalid')
  }
  assertCanonicalBytes(kdf.salt, 16)
  assertCanonicalBytes(kdf.userKekSalt, 16)
}

function assertEnvelope(envelope: VaultEnvelope, spaceId: string, revision: number, allowV2: boolean): void {
  if (!envelope || envelope.format !== 'key-vault-envelope' ||
      (envelope.formatVersion !== 1 && !(allowV2 && envelope.formatVersion === 2)) ||
      envelope.spaceId !== spaceId || typeof envelope.vaultId !== 'string' || !envelope.vaultId ||
      !Array.isArray(envelope.wrappedKeys) || envelope.wrappedKeys.length === 0 ||
      envelope.payload?.algorithm !== 'AES-GCM') throw new Error('Transferred Space is invalid')
  assertTransferKdf(envelope.kdf)
  envelope.wrappedKeys.forEach(assertWrappedKey)
  assertCanonicalBytes(envelope.payload.iv, 12, 12)
  assertCanonicalBytes(envelope.payload.ciphertext, 16)
  assertCanonicalBytes(envelope.payloadHash, 32, 32)
  if (envelope.formatVersion === 2) {
    if (envelope.syncRevision?.revision !== revision) throw new Error('Transferred Space revision is invalid')
    assertCanonicalBytes(envelope.syncRevision.mac, 32, 32)
  }
}

/** Shape check only; the checksum is verified when the key file is used to unlock (validateKeyFile). */
function assertKeyFileShape(value: unknown): void {
  if (!value || typeof value !== 'object' || Array.isArray(value)) throw new Error('Transferred key file is invalid')
  const file = value as Record<string, unknown>
  const keys = ['format', 'version', 'keyId', 'keyData', 'checksum', 'createdAt']
  if (Object.keys(file).some((key) => !keys.includes(key)) || file.format !== 'key-vault-key-file' || file.version !== 1 ||
      typeof file.keyId !== 'string' || file.keyId.length === 0 || file.keyId.length > 200 ||
      typeof file.checksum !== 'string' || typeof file.createdAt !== 'string' || Number.isNaN(Date.parse(file.createdAt)) ||
      typeof file.keyData !== 'string' || !TOKEN_PATTERN.test(file.keyData)) {
    throw new Error('Transferred key file is invalid')
  }
}

function assertTransfer(value: DeviceTransferV1, allowV2: boolean): void {
  if (value.format !== 'key-vault-device-transfer-plaintext' || value.version !== 1) {
    throw new Error('Device transfer version is invalid')
  }
  const allowed = new Set(['format', 'version', 'syncBaseUrl', 'organizationId', 'userId', 'ownerUserId', 'role',
    'deviceId', 'deviceToken', 'spaces', 'wrappedManagementKey', 'keyFile', 'issuedAt', 'expiresAt', 'ownerRotationSigner', 'revocationHistoryHead', 'revocationHistoryOrigin', 'recoverySharedKey', 'recoveryPersonal'])
  if (Object.keys(value).some((key) => !allowed.has(key))) throw new Error('Device transfer contains unsupported fields')
  const fields = [value.syncBaseUrl, value.organizationId, value.userId, value.ownerUserId,
    value.deviceId, value.issuedAt, value.expiresAt]
  if (fields.some((field) => typeof field !== 'string' || field.length === 0 || field.length > 2048)) {
    throw new Error('Device transfer metadata is invalid')
  }
  if (!TOKEN_PATTERN.test(value.deviceToken) || fromBase64Url(value.deviceToken).length !== 32) {
    throw new Error('Device token must contain exactly 32 random bytes')
  }
  if (value.role !== 'owner' && value.role !== 'manager' && value.role !== 'member') throw new Error('Device role is invalid')
  if (value.role === 'owner' && value.userId !== value.ownerUserId) throw new Error('Owner transfer identity is invalid')
  if (value.ownerRotationSigner !== undefined) {
    if (!allowV2) throw new Error('Owner rotation signer requires confirmed pairing')
    assertOwnerRotationSigner(value.ownerRotationSigner, value)
  }
  if (value.revocationHistoryHead !== undefined) {
    if (!allowV2) throw new Error('Revocation history requires confirmed pairing')
    const head = value.revocationHistoryHead
    if (!head || typeof head !== 'object' || Object.keys(head).length !== 3 ||
        !isIdentityUuid(head.organizationId) || head.organizationId !== value.organizationId ||
        !Number.isSafeInteger(head.revision) || head.revision < 1 ||
        typeof head.hash !== 'string' || !/^[0-9a-f]{64}$/u.test(head.hash)) {
      throw new Error('Device transfer revocation history is invalid')
    }
  }
  if (value.revocationHistoryOrigin !== undefined) {
    const origin = value.revocationHistoryOrigin
    if (!allowV2 || !value.ownerRotationSigner || !value.revocationHistoryHead || !origin) {
      throw new Error('Device transfer revocation history origin is invalid')
    }
    assertOwnerRotationSigner(origin, { organizationId: value.organizationId, ownerUserId: origin.ownerUserId })
  }
  const syncUrl = new URL(value.syncBaseUrl)
  if (syncUrl.username || syncUrl.password || syncUrl.search || syncUrl.hash ||
      (syncUrl.protocol !== 'https:' && !['localhost', '127.0.0.1'].includes(syncUrl.hostname))) {
    throw new Error('Sync URL is invalid')
  }
  if (!value.spaces || typeof value.spaces !== 'object' ||
      Object.keys(value.spaces).some((key) => key !== 'shared' && key !== 'personal')) {
    throw new Error('Transferred Space bindings are invalid')
  }
  if (value.recoverySharedKey !== undefined) {
    const key = value.recoverySharedKey
    if (!allowV2 || value.role === 'owner' || value.keyFile !== undefined || !key ||
        Object.keys(key).length !== 4) {
      throw new Error('Transferred staff recovery key is invalid')
    }
    assertP256PublicKey(key.senderPublicKey)
    assertCanonicalBytes(key.salt, 32, 32)
    assertCanonicalBytes(key.iv, 12, 12)
    assertCanonicalBytes(key.ciphertext, 48, 48)
  }
  if (value.recoveryPersonal !== undefined) {
    const recovery = value.recoveryPersonal
    if (!allowV2 || value.role === 'owner' || value.keyFile !== undefined || !recovery ||
        Object.keys(recovery).length !== 2) throw new Error('Transferred personal recovery is invalid')
    for (const wrap of [recovery.credentialWrap, recovery.nextKeyWrap]) {
      assertWrappedKey(wrap)
      if (wrap.recipientType !== 'user' || wrap.recipientId !== value.userId) {
        throw new Error('Transferred personal recovery has a different recipient')
      }
    }
    assertTransferKdf(recovery.credentialWrap.kdf)
  }
  for (const kind of ['shared', 'personal'] as const) {
    const space = value.spaces[kind]
    if (!space || Object.keys(space).some((key) => !['spaceId', 'revision', 'envelope'].includes(key)) ||
        !Number.isSafeInteger(space.revision) || space.revision < 1 ||
        typeof space.spaceId !== 'string' || !space.spaceId) throw new Error('Transferred Space is invalid')
    assertEnvelope(space.envelope, space.spaceId, space.revision, allowV2)
    const userWrap = space.envelope.wrappedKeys.find((key) =>
      key.recipientType === 'user' && key.recipientId === value.userId)
    const recovery = kind === 'shared' ? value.recoverySharedKey : value.recoveryPersonal
    if (!userWrap && !recovery) throw new Error('Transferred Space has no key for this user')
    if (kind === 'personal' && recovery && (userWrap || space.envelope.formatVersion !== 2)) {
      throw new Error('Transferred personal recovery has no matching Space')
    }
  }
  if (value.role === 'owner' && !value.wrappedManagementKey) throw new Error('Owner management key wrap is missing')
  if (value.role !== 'owner' && value.wrappedManagementKey !== undefined) throw new Error('Management key wrap is owner-only')
  if (value.wrappedManagementKey && (value.wrappedManagementKey.recipientType !== 'user' ||
      value.wrappedManagementKey.recipientId !== value.userId || value.wrappedManagementKey.algorithm !== 'AES-GCM')) {
    throw new Error('Owner management key wrap is invalid')
  }
  if (value.wrappedManagementKey) assertWrappedKey(value.wrappedManagementKey)
  if (value.keyFile !== undefined) assertKeyFileShape(value.keyFile)
  const issuedAt = Date.parse(value.issuedAt)
  const expiresAt = Date.parse(value.expiresAt)
  if (!Number.isFinite(issuedAt) || !Number.isFinite(expiresAt) || expiresAt <= issuedAt ||
      expiresAt - issuedAt > 15 * 60 * 1000 + CLOCK_SKEW_ALLOWANCE_MS) {
    throw new Error('Device transfer expiry is invalid')
  }
}

export function validateDeviceTransfer(value: unknown, allowV2 = false): asserts value is DeviceTransferV1 {
  if (!value || typeof value !== 'object' || Array.isArray(value)) throw new Error('Device transfer is invalid')
  assertTransfer(value as DeviceTransferV1, allowV2)
}

function transferAad(pairingId: string, senderPublicKey: string, recipientPublicKey: string): Uint8Array {
  return utf8(`1\0${pairingId}\0${senderPublicKey}\0${recipientPublicKey}\0device-transfer`)
}

async function importP256PublicKey(value: string): Promise<CryptoKey> {
  return crypto.subtle.importKey(
    'raw', assertP256PublicKey(value) as BufferSource,
    { name: 'ECDH', namedCurve: 'P-256' }, false, [],
  )
}

export async function deriveP256EnvelopeKey(
  privateKey: CryptoKey,
  otherPublicKey: string,
  info: Uint8Array,
  salt: Uint8Array,
): Promise<CryptoKey> {
  const sharedSecret = new Uint8Array(await crypto.subtle.deriveBits(
    { name: 'ECDH', public: await importP256PublicKey(otherPublicKey) }, privateKey, 256,
  ))
  try {
    const material = await crypto.subtle.importKey('raw', sharedSecret as BufferSource, 'HKDF', false, ['deriveKey'])
    return crypto.subtle.deriveKey({
      name: 'HKDF', hash: 'SHA-256', salt: salt as BufferSource,
      info: info as BufferSource,
    }, material, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt'])
  } finally {
    sharedSecret.fill(0)
  }
}

export async function generatePairingKeyPair(): Promise<PairingKeyPair> {
  const keys = await crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, false, ['deriveBits']) as CryptoKeyPair
  const publicKey = toBase64Url(new Uint8Array(await crypto.subtle.exportKey('raw', keys.publicKey)))
  assertP256PublicKey(publicKey)
  return { privateKey: keys.privateKey, publicKey }
}

export function generateDeviceToken(): string {
  return toBase64Url(randomBytes(32))
}

export async function hashDeviceToken(deviceToken: string): Promise<string> {
  if (!TOKEN_PATTERN.test(deviceToken) || fromBase64Url(deviceToken).length !== 32) {
    throw new Error('Device token must contain exactly 32 random bytes')
  }
  return toBase64Url(await sha256(utf8(deviceToken)))
}

export async function encryptDeviceTransfer(
  transfer: DeviceTransferV1,
  pairingId: string,
  sender: PairingKeyPair,
  recipientPublicKey: string,
): Promise<EncryptedDeviceTransferV1> {
  return sealDeviceTransfer(transfer, sender, recipientPublicKey, 1, transferAad(pairingId, sender.publicKey, recipientPublicKey))
}

async function sealDeviceTransfer<Version extends 1 | 2>(
  transfer: DeviceTransferV1,
  sender: PairingKeyPair,
  recipientPublicKey: string,
  version: Version,
  associatedData: Uint8Array,
): Promise<EncryptedDeviceTransfer<Version>> {
  validateDeviceTransfer(transfer, version === 2)
  assertP256PublicKey(sender.publicKey)
  assertP256PublicKey(recipientPublicKey)
  const salt = randomBytes(32)
  const iv = randomBytes(12)
  const plaintext = utf8(JSON.stringify(transfer))
  try {
    const ciphertext = new Uint8Array(await crypto.subtle.encrypt({
      name: 'AES-GCM', iv: iv as BufferSource,
      additionalData: associatedData as BufferSource,
    }, await deriveP256EnvelopeKey(sender.privateKey, recipientPublicKey, concatBytes(TRANSFER_INFO_PREFIX, associatedData), salt), plaintext as BufferSource))
    return {
      format: TRANSFER_FORMAT, version, algorithm: TRANSFER_ALGORITHM,
      senderPublicKey: sender.publicKey, recipientPublicKey,
      salt: toBase64Url(salt), iv: toBase64Url(iv), ciphertext: toBase64Url(ciphertext),
    }
  } finally {
    plaintext.fill(0)
  }
}

export async function decryptDeviceTransfer(
  envelope: EncryptedDeviceTransferV1,
  pairingId: string,
  recipient: PairingKeyPair,
  expected: Pick<DeviceTransferV1, 'organizationId' | 'userId' | 'deviceId'>,
): Promise<DeviceTransferV1> {
  return openDeviceTransfer(envelope, recipient, expected, 1,
    () => transferAad(pairingId, envelope.senderPublicKey, envelope.recipientPublicKey))
}

async function openDeviceTransfer(
  envelope: EncryptedDeviceTransfer<1 | 2>,
  recipient: PairingKeyPair,
  expected: Pick<DeviceTransferV1, 'organizationId' | 'userId' | 'deviceId'>,
  version: 1 | 2,
  getAssociatedData: () => Uint8Array | Promise<Uint8Array>,
): Promise<DeviceTransferV1> {
  try {
    if (envelope.format !== TRANSFER_FORMAT || envelope.version !== version || envelope.algorithm !== TRANSFER_ALGORITHM) {
      throw new Error('Unsupported transfer')
    }
    if (envelope.recipientPublicKey !== recipient.publicKey) throw new Error('Recipient mismatch')
    const salt = fromBase64Url(envelope.salt)
    const iv = fromBase64Url(envelope.iv)
    const ciphertext = fromBase64Url(envelope.ciphertext)
    if (salt.length !== 32 || iv.length !== 12 || ciphertext.length < 16) throw new Error('Invalid transfer encoding')
    const associatedData = await getAssociatedData()
    const plaintext = new Uint8Array(await crypto.subtle.decrypt({
      name: 'AES-GCM', iv: iv as BufferSource,
      additionalData: associatedData as BufferSource,
    }, await deriveP256EnvelopeKey(recipient.privateKey, envelope.senderPublicKey, concatBytes(TRANSFER_INFO_PREFIX, associatedData), salt), ciphertext as BufferSource))
    try {
      const transfer = JSON.parse(decodeUtf8(plaintext)) as DeviceTransferV1
      validateDeviceTransfer(transfer, version === 2)
      if (transfer.organizationId !== expected.organizationId || transfer.userId !== expected.userId ||
          transfer.deviceId !== expected.deviceId) throw new Error('Device transfer identity mismatch')
      if (Date.parse(transfer.expiresAt) <= Date.now()) throw new Error('Device transfer expired')
      return transfer
    } finally {
      plaintext.fill(0)
    }
  } catch {
    throw new DevicePairingCryptoError()
  }
}

function assertConfirmedDeviceTransfer(transfer: DeviceTransferV1, transcript: TransferTranscript): void {
  if (transfer.organizationId !== transcript.organizationId || transfer.syncBaseUrl !== transcript.syncBaseUrl ||
      transfer.userId !== transcript.sender.userId || transfer.userId !== transcript.recipient.userId ||
      transfer.role !== transcript.sender.role || transfer.role !== transcript.recipient.role ||
      transfer.deviceId !== transcript.recipient.deviceId || Date.parse(transfer.expiresAt) !== transcript.expiresAt ||
      ((transfer.recoverySharedKey !== undefined || transfer.recoveryPersonal !== undefined ||
        transfer.revocationHistoryOrigin !== undefined) && !transcript.staffRecovery) ||
      (transcript.staffRecovery && transfer.keyFile !== undefined)) {
    throw new DevicePairingCryptoError('Device transfer does not match the confirmed transaction')
  }
}

export async function encryptConfirmedDeviceTransfer(
  transfer: DeviceTransferV1,
  sender: PairingKeyPair,
  transcript: TransferTranscript,
  secret: Uint8Array,
  recipientConfirmation: string,
): Promise<EncryptedDeviceTransferV2> {
  const expected = structuredClone(transcript)
  if (expected.purpose !== 'device-pairing' || sender.publicKey !== expected.sender.publicKey ||
      !await verifyTransferConfirmation(secret, 'recipient', expected, recipientConfirmation)) {
    throw new DevicePairingCryptoError('Device transfer recipient confirmation failed')
  }
  const associatedData = await transferTranscriptDigest(expected)
  assertConfirmedDeviceTransfer(transfer, expected)
  return sealDeviceTransfer(transfer, sender, expected.recipient.publicKey, 2, associatedData)
}

export async function decryptConfirmedDeviceTransfer(
  envelope: EncryptedDeviceTransfer<1 | 2>,
  recipient: PairingKeyPair,
  transcript: TransferTranscript,
  secret: Uint8Array,
  senderConfirmation: string,
): Promise<DeviceTransferV1> {
  const expected = structuredClone(transcript)
  const sealed = structuredClone(envelope)
  const { deviceId, userId } = expected.recipient
  if (sealed?.version !== 2 || expected.purpose !== 'device-pairing' || !deviceId ||
      sealed.senderPublicKey !== expected.sender.publicKey || sealed.recipientPublicKey !== expected.recipient.publicKey ||
      recipient.publicKey !== expected.recipient.publicKey ||
      !await verifyTransferConfirmation(secret, 'sender', expected, senderConfirmation)) {
    throw new DevicePairingCryptoError()
  }
  const transfer = await openDeviceTransfer(sealed, recipient, { organizationId: expected.organizationId, userId, deviceId },
    2, () => transferTranscriptDigest(expected))
  assertConfirmedDeviceTransfer(transfer, expected)
  return transfer
}

export async function pairingFingerprintPhrase(
  pairingId: string,
  approverPublicKey: string,
  newDevicePublicKey: string,
): Promise<string> {
  const digest = await sha256(concatBytes(
    FINGERPRINT_PREFIX, utf8(pairingId), assertP256PublicKey(approverPublicKey), assertP256PublicKey(newDevicePublicKey),
  ))
  return [...digest.slice(0, 4)].map((byte) =>
    `${FINGERPRINT_SYLLABLES[byte >>> 4]}-${FINGERPRINT_SYLLABLES[byte & 0x0f]}`).join(' ')
}
