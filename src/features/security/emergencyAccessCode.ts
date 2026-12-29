import { argon2id } from 'hash-wasm'
import {
  DEFAULT_KDF_ITERATIONS,
  concatBytes,
  DEFAULT_KDF_MEMORY_KIB,
  fromBase64Url,
  fromCrockfordBase32,
  isSupportedKdfCost,
  randomBytes,
  toBase64Url,
  toCrockfordBase32,
  utf8,
} from '../../core'
import { isIdentityUuid } from '../../core/identityUuid'
import { revocationRecordBytes } from '../../core/revocationHistory'
import {
  deriveVerifiedLocalUserKek,
  unlockLocalVaultWithUserKek,
  type LocalVaultUnlockTarget,
  UserKekMismatchError,
} from '../../storage/vaultPersistence'
import { t } from '../../i18n/translate.ts'

/**
 * Emergency access code: a second slot into the vault, like Windows Hello, that the owner hands to a trusted
 * person on paper. The user KEK is wrapped with a key derived from a random code (Argon2id at the same cost as
 * the main passphrase, then HKDF), so the code alone opens the vault without the key file. The record lives in
 * this device's localStorage only; the change of the main key clears it together with the Windows Hello record.
 */
export const EMERGENCY_ACCESS_STORAGE_PREFIX = 'key-vault.emergency-access.v1.'
const CODE_BYTES = 20
const GROUP = 4
const WRAP_KEY_INFO = utf8('key-vault-emergency-access-wrap-key-v1')
const RECORD_AAD_PREFIX = 'key-vault-emergency-access-record-v1'
// Fixed for version 1, apart from today's default cost: raising the default must not make a code already on paper unreadable.
const RECORD_V1_MIN_MEMORY_KIB = 64 * 1024
const RECORD_V1_MIN_ITERATIONS = 3
const UUID_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/iu
// RFC 8410 OneAsymmetricKey prefix for a 32-byte Ed25519 seed.
const ED25519_SEED_PREFIX = Uint8Array.of(0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20)
const RECOVERY_SIGNING_INFO = utf8('key-vault/owner-recovery-signing-key/v1')

export interface EmergencyAccessKdf {
  name: 'argon2id'
  salt: string
  memoryKiB: number
  iterations: number
  parallelism: number
}

export interface EmergencyAccessRecordV1 {
  version: 1
  vaultId: string
  userId: string
  createdAt: string
  lastUsedAt?: string
  kdf: EmergencyAccessKdf
  iv: string
  wrappedKey: string
}

/** What the security settings show about the code; never the code itself. */
export interface EmergencyAccessSummary {
  createdAt: string
  lastUsedAt?: string
}

export class EmergencyAccessCodeMismatchError extends Error {
  constructor() {
    super(t('緊急用アクセスコードが正しくありません。'))
    this.name = 'EmergencyAccessCodeMismatchError'
  }
}

export class EmergencyAccessRevokedError extends Error {
  constructor() {
    super(t('この端末には、この金庫の緊急用アクセスコードがありません。取り消されたか、作り直されています。'))
    this.name = 'EmergencyAccessRevokedError'
  }
}

function recordAad(vaultId: string, userId: string, createdAt: string): Uint8Array {
  return utf8(`${RECORD_AAD_PREFIX}\0${vaultId}\0${userId}\0${createdAt}`)
}

function requireBytes(value: Uint8Array, length: number, name: string): void {
  if (value.length !== length) throw new Error(`${name} must be ${length} bytes`)
}

function validateRecord(record: EmergencyAccessRecordV1): EmergencyAccessRecordV1 {
  if (record.version !== 1 || !UUID_PATTERN.test(record.vaultId) || !UUID_PATTERN.test(record.userId)) throw new Error('Emergency access record identity is invalid')
  if (typeof record.createdAt !== 'string' || Number.isNaN(Date.parse(record.createdAt))) throw new Error('Emergency access record date is invalid')
  if (record.lastUsedAt !== undefined && Number.isNaN(Date.parse(record.lastUsedAt))) throw new Error('Emergency access record date is invalid')
  const kdf = record.kdf
  // A record is never accepted below the cost version 1 was made with, so it cannot be weakened in place.
  if (kdf?.name !== 'argon2id' || kdf.memoryKiB < RECORD_V1_MIN_MEMORY_KIB
    || kdf.iterations < RECORD_V1_MIN_ITERATIONS || kdf.parallelism < 1) throw new Error('Emergency access KDF is too weak')
  if (!isSupportedKdfCost(kdf.memoryKiB, kdf.iterations, kdf.parallelism)) throw new Error('Emergency access KDF cost is invalid')
  requireBytes(fromBase64Url(kdf.salt), 16, 'Emergency access salt')
  requireBytes(fromBase64Url(record.iv), 12, 'Emergency access IV')
  requireBytes(fromBase64Url(record.wrappedKey), 48, 'Emergency access wrapped key')
  return record
}

/** 160 random bits as Crockford Base32 (no I, L, O, U) in eight groups of four. */
export function generateEmergencyAccessCode(): string {
  const bytes = randomBytes(CODE_BYTES)
  try {
    const text = toCrockfordBase32(bytes)
    return Array.from({ length: text.length / GROUP }, (_, index) => text.slice(index * GROUP, index * GROUP + GROUP)).join('-')
  } finally { bytes.fill(0) }
}

function codeBytes(code: string): Uint8Array {
  try { return fromCrockfordBase32(code, CODE_BYTES) }
  catch { throw new EmergencyAccessCodeMismatchError() }
}

interface OwnerRecoveryProof {
  organizationId: string
  userId: string
  previousDeviceId: string
  previousSigningKeyId: string
  deviceId: string
  signingKeyId: string
  publicKey: string
  previousRevision: number
  previousHash: string
}

async function recoverySigningKey(
  code: string, organizationId: string, userId: string, extractable: boolean,
): Promise<CryptoKey> {
  if (!isIdentityUuid(organizationId) || !isIdentityUuid(userId)) throw new Error('OWNER_RECOVERY_IDENTITY_INVALID')
  const secret = codeBytes(code)
  let seed: Uint8Array | undefined
  let pkcs8: Uint8Array | undefined
  try {
    const material = await crypto.subtle.importKey('raw', secret as BufferSource, 'HKDF', false, ['deriveBits'])
    seed = new Uint8Array(await crypto.subtle.deriveBits({
      name: 'HKDF', hash: 'SHA-256', salt: utf8(JSON.stringify([organizationId, userId])) as BufferSource,
      info: RECOVERY_SIGNING_INFO as BufferSource,
    }, material, 256))
    pkcs8 = concatBytes(ED25519_SEED_PREFIX, seed)
    return await crypto.subtle.importKey('pkcs8', pkcs8 as BufferSource, 'Ed25519', extractable, ['sign'])
  } finally {
    secret.fill(0)
    seed?.fill(0)
    pkcs8?.fill(0)
  }
}

export async function deriveOwnerRecoveryPublicKey(code: string, organizationId: string, userId: string): Promise<string> {
  const key = await recoverySigningKey(code, organizationId, userId, true)
  // WebCrypto derives the public component when importing the seed.
  const { x } = await crypto.subtle.exportKey('jwk', key)
  if (typeof x !== 'string' || !/^[A-Za-z0-9_-]{43}$/u.test(x)) throw new Error('OWNER_RECOVERY_KEY_INVALID')
  return x
}

export function ownerRecoveryProofBytes(proof: OwnerRecoveryProof): Uint8Array {
  const { organizationId, userId, previousDeviceId, previousSigningKeyId, deviceId, signingKeyId, publicKey,
    previousRevision, previousHash } = proof
  if (![organizationId, userId, previousDeviceId, previousSigningKeyId, deviceId, signingKeyId].every(isIdentityUuid) ||
      previousDeviceId === deviceId || previousSigningKeyId === signingKeyId ||
      !Number.isSafeInteger(previousRevision + 1) || previousRevision < 1 ||
      typeof previousHash !== 'string' || !/^[0-9a-f]{64}$/u.test(previousHash) ||
      typeof publicKey !== 'string' || !/^[A-Za-z0-9_-]{43}$/u.test(publicKey) ||
      toBase64Url(fromBase64Url(publicKey)) !== publicKey) throw new Error('OWNER_RECOVERY_PROOF_INVALID')
  return revocationRecordBytes({
    organizationId, actorUserId: userId, actorDeviceId: previousDeviceId, actorSigningKeyId: previousSigningKeyId,
    actorRole: 'owner', action: 'owner-recover', targetUserId: userId,
    revokedDeviceIds: [previousDeviceId], revokedSigningKeyIds: [previousSigningKeyId],
    previousRevision, previousHash, revision: previousRevision + 1,
    recoveredOwner: { deviceId, signingKeyId, publicKey },
  })
}

export async function signOwnerRecoveryProof(code: string, proof: OwnerRecoveryProof): Promise<string> {
  const bytes = ownerRecoveryProofBytes(proof)
  const key = await recoverySigningKey(code, proof.organizationId, proof.userId, false)
  return toBase64Url(new Uint8Array(await crypto.subtle.sign('Ed25519', key, bytes as BufferSource)))
}

async function wrappingKey(code: string, kdf: EmergencyAccessKdf): Promise<CryptoKey> {
  const secret = codeBytes(code)
  let stretched: Uint8Array | undefined
  try {
    stretched = await argon2id({
      password: secret,
      salt: fromBase64Url(kdf.salt),
      iterations: kdf.iterations,
      parallelism: kdf.parallelism,
      memorySize: kdf.memoryKiB,
      hashLength: 32,
      outputType: 'binary',
    })
    const input = await crypto.subtle.importKey('raw', stretched as BufferSource, 'HKDF', false, ['deriveKey'])
    return await crypto.subtle.deriveKey(
      { name: 'HKDF', hash: 'SHA-256', salt: fromBase64Url(kdf.salt) as BufferSource, info: WRAP_KEY_INFO as BufferSource },
      input,
      { name: 'AES-GCM', length: 256 },
      false,
      ['encrypt', 'decrypt'],
    )
  } finally {
    secret.fill(0)
    stretched?.fill(0)
  }
}

export async function sealEmergencyAccessCode(input: {
  vaultId: string
  userId: string
  code: string
  userKek: Uint8Array
  createdAt: string
}): Promise<EmergencyAccessRecordV1> {
  requireBytes(input.userKek, 32, 'User KEK')
  const kdf: EmergencyAccessKdf = {
    name: 'argon2id', salt: toBase64Url(randomBytes(16)), memoryKiB: DEFAULT_KDF_MEMORY_KIB, iterations: DEFAULT_KDF_ITERATIONS, parallelism: 1,
  }
  const iv = randomBytes(12)
  const key = await wrappingKey(input.code, kdf)
  const wrappedKey = new Uint8Array(await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv: iv as BufferSource, additionalData: recordAad(input.vaultId, input.userId, input.createdAt) as BufferSource },
    key,
    input.userKek as BufferSource,
  ))
  return validateRecord({
    version: 1, vaultId: input.vaultId, userId: input.userId, createdAt: input.createdAt,
    kdf, iv: toBase64Url(iv), wrappedKey: toBase64Url(wrappedKey),
  })
}

/** Returns the user KEK the record wraps. A missing record or one made for another vault or user is "revoked". */
export async function openEmergencyAccessCode(
  recordValue: EmergencyAccessRecordV1 | null,
  target: LocalVaultUnlockTarget,
  code: string,
): Promise<Uint8Array> {
  if (!recordValue || recordValue.vaultId !== target.vaultId || recordValue.userId !== target.userId) throw new EmergencyAccessRevokedError()
  const record = validateRecord(recordValue)
  const key = await wrappingKey(code, record.kdf)
  let userKek: Uint8Array
  try {
    userKek = new Uint8Array(await crypto.subtle.decrypt(
      { name: 'AES-GCM', iv: fromBase64Url(record.iv) as BufferSource, additionalData: recordAad(record.vaultId, record.userId, record.createdAt) as BufferSource },
      key,
      fromBase64Url(record.wrappedKey) as BufferSource,
    ))
  } catch { throw new EmergencyAccessCodeMismatchError() }
  requireBytes(userKek, 32, 'User KEK')
  return userKek
}

export function markEmergencyAccessUsed(record: EmergencyAccessRecordV1, at: string): EmergencyAccessRecordV1 {
  return validateRecord({ ...record, lastUsedAt: at })
}

/** The stamped record, or null when it was revoked or replaced while the code was being checked. */
export function emergencyAccessAfterUse(current: EmergencyAccessRecordV1 | null, before: EmergencyAccessRecordV1, at: string): EmergencyAccessRecordV1 | null {
  return current && JSON.stringify(current) === JSON.stringify(before) ? markEmergencyAccessUsed(current, at) : null
}

export function emergencyAccessSummary(record: EmergencyAccessRecordV1 | null): EmergencyAccessSummary | null {
  return record ? { createdAt: record.createdAt, ...(record.lastUsedAt ? { lastUsedAt: record.lastUsedAt } : {}) } : null
}

export function readEmergencyAccessRecord(vaultId: string, storage: Pick<Storage, 'getItem'> = localStorage): EmergencyAccessRecordV1 | null {
  const saved = storage.getItem(EMERGENCY_ACCESS_STORAGE_PREFIX + vaultId)
  if (!saved) return null
  return validateRecord(JSON.parse(saved) as EmergencyAccessRecordV1)
}

export function saveEmergencyAccessRecord(recordValue: EmergencyAccessRecordV1, storage: Pick<Storage, 'setItem'> = localStorage): void {
  const record = validateRecord(recordValue)
  storage.setItem(EMERGENCY_ACCESS_STORAGE_PREFIX + record.vaultId, JSON.stringify(record))
}

/** Revoking deletes the only wrapped copy of the key on this device, so the code opens nothing afterwards. */
export function revokeEmergencyAccessCode(vaultId: string, storage: Pick<Storage, 'removeItem' | 'getItem'> = localStorage): void {
  storage.removeItem(EMERGENCY_ACCESS_STORAGE_PREFIX + vaultId)
  if (storage.getItem(EMERGENCY_ACCESS_STORAGE_PREFIX + vaultId) !== null) throw new Error(t('緊急用アクセスコードを取り消せませんでした。'))
}

/**
 * Checks the main passphrase and key file against the open vault, then makes a new code and replaces any
 * earlier one. The code is returned once for the screen and is not kept anywhere.
 */
export async function createEmergencyAccessCodeForVault(
  passphrase: string,
  keyFile: unknown,
  expectedTarget: LocalVaultUnlockTarget,
  now = new Date(),
): Promise<{ code: string; summary: EmergencyAccessSummary }> {
  let userKek: Uint8Array | undefined
  try {
    const verified = await deriveVerifiedLocalUserKek(passphrase, keyFile)
    userKek = verified.userKek
    if (verified.target.vaultId !== expectedTarget.vaultId || verified.target.userId !== expectedTarget.userId) {
      throw new Error(t('開いている金庫と解錠情報が一致しません。'))
    }
    const code = generateEmergencyAccessCode()
    const record = await sealEmergencyAccessCode({ ...expectedTarget, code, userKek, createdAt: now.toISOString() })
    saveEmergencyAccessRecord(record)
    return { code, summary: emergencyAccessSummary(record)! }
  } finally { userKek?.fill(0) }
}

/** Opens the local vault with the code alone and stamps the record with the time it was used. */
export async function unlockWithEmergencyAccessCode(
  target: LocalVaultUnlockTarget,
  code: string,
  now = new Date(),
  unlock: (userKek: Uint8Array) => ReturnType<typeof unlockLocalVaultWithUserKek> = unlockLocalVaultWithUserKek,
): ReturnType<typeof unlockLocalVaultWithUserKek> {
  let record: EmergencyAccessRecordV1 | null
  try { record = readEmergencyAccessRecord(target.vaultId) }
  catch { record = null }
  let userKek: Uint8Array | undefined
  try {
    userKek = await openEmergencyAccessCode(record, target, code)
    let result: Awaited<ReturnType<typeof unlockLocalVaultWithUserKek>>
    try { result = await unlock(userKek) }
    catch (error) {
      if (error instanceof UserKekMismatchError) throw new Error(t('この緊急用アクセスコードは、今の金庫の鍵と合いません。持ち主に作り直してもらってください。'))
      throw new Error(t('端末内の金庫を開けませんでした。'))
    }
    // The stamp is for the owner to see later; failing to write it must not keep the trusted person out.
    try {
      const stamped = emergencyAccessAfterUse(readEmergencyAccessRecord(target.vaultId), record!, now.toISOString())
      if (stamped) saveEmergencyAccessRecord(stamped)
    } catch { /* shown by the banner anyway */ }
    return result
  } finally { userKek?.fill(0) }
}
