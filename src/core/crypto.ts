import { argon2id } from 'hash-wasm'
import { concatBytes, decodeUtf8, fromBase64Url, randomBytes, sha256, toBase64Url, utf8 } from './encoding'
import { isLiveKeyBuffer } from './liveKey'
import type {
  KdfParameters,
  VaultDocument,
  VaultEnvelope,
  WrappedSpaceKey,
} from './types'
import { t } from '../i18n/translate.ts'

const USER_KEK_INFO = utf8('Key Vault User KEK v1')
const MIN_MEMORY_KIB = 19 * 1024
const MIN_ITERATIONS = 2
const MAX_MEMORY_KIB = 1024 * 1024
const MAX_ITERATIONS = 20
const MAX_PARALLELISM = 16
/** The Argon2id cost new keys are derived with; a key change never stays below it. */
export const DEFAULT_KDF_MEMORY_KIB = 64 * 1024
export const DEFAULT_KDF_ITERATIONS = 3

export interface UserKekOptions {
  passwordSalt?: Uint8Array
  userKekSalt?: Uint8Array
  memoryKiB?: number
  iterations?: number
  parallelism?: number
}

export interface DerivedUserKek {
  key: Uint8Array
  kdf: KdfParameters
}

export class VaultCryptoError extends Error {
  constructor(message = 'Vault could not be decrypted or was modified') {
    super(message)
    this.name = 'VaultCryptoError'
  }
}

function assert32ByteKey(key: Uint8Array, name: string): void {
  if (key.length !== 32) throw new Error(`${name} must be exactly 32 bytes`)
}

function isIntegerInRange(value: unknown, min: number, max: number): boolean {
  return typeof value === 'number' && Number.isSafeInteger(value) && value >= min && value <= max
}

function invalidKdfParameter(memoryKiB: unknown, iterations: unknown, parallelism: unknown): string | undefined {
  if (!isIntegerInRange(memoryKiB, MIN_MEMORY_KIB, MAX_MEMORY_KIB)) return 'memory'
  if (!isIntegerInRange(iterations, MIN_ITERATIONS, MAX_ITERATIONS)) return 'iterations'
  if (!isIntegerInRange(parallelism, 1, MAX_PARALLELISM)) return 'parallelism'
}

export function isSupportedKdfCost(memoryKiB: unknown, iterations: unknown, parallelism: unknown): boolean {
  return invalidKdfParameter(memoryKiB, iterations, parallelism) === undefined
}

function assertKdfParameters(memoryKiB: number, iterations: number, parallelism: number): void {
  const invalid = invalidKdfParameter(memoryKiB, iterations, parallelism)
  if (invalid) throw new Error(`Argon2 ${invalid} is outside the supported range`)
}

export async function deriveUserKek(
  password: string,
  keyFileSecret: Uint8Array,
  options: UserKekOptions = {},
): Promise<DerivedUserKek> {
  assert32ByteKey(keyFileSecret, 'Key file secret')
  const passwordSalt = options.passwordSalt ?? randomBytes(16)
  const userKekSalt = options.userKekSalt ?? randomBytes(32)
  if (passwordSalt.length < 16) throw new Error('Password salt must be at least 16 bytes')
  if (userKekSalt.length < 16) throw new Error('User KEK salt must be at least 16 bytes')
  const memoryKiB = options.memoryKiB ?? DEFAULT_KDF_MEMORY_KIB
  const iterations = options.iterations ?? DEFAULT_KDF_ITERATIONS
  const parallelism = options.parallelism ?? 1
  assertKdfParameters(memoryKiB, iterations, parallelism)

  const passwordKey = await argon2id({
    password: utf8(password),
    salt: passwordSalt,
    iterations,
    parallelism,
    memorySize: memoryKiB,
    hashLength: 32,
    outputType: 'binary',
  })
  const combinedKeyMaterial = concatBytes(passwordKey, keyFileSecret)
  try {
    const hkdfInput = await crypto.subtle.importKey(
      'raw',
      combinedKeyMaterial as BufferSource,
      'HKDF',
      false,
      ['deriveBits'],
    )
    const key = new Uint8Array(await crypto.subtle.deriveBits(
      {
        name: 'HKDF',
        hash: 'SHA-256',
        salt: userKekSalt as BufferSource,
        info: USER_KEK_INFO as BufferSource,
      },
      hkdfInput,
      256,
    ))
    return {
      key,
      kdf: {
        name: 'argon2id',
        salt: toBase64Url(passwordSalt),
        userKekSalt: toBase64Url(userKekSalt),
        memoryKiB,
        iterations,
        parallelism,
      },
    }
  } finally {
    combinedKeyMaterial.fill(0)
    passwordKey.fill(0)
  }
}

export async function deriveUserKekFromMetadata(
  password: string,
  keyFileSecret: Uint8Array,
  kdf: KdfParameters,
): Promise<Uint8Array> {
  if (kdf.name !== 'argon2id') throw new Error('Unsupported KDF')
  return (await deriveUserKek(password, keyFileSecret, {
    passwordSalt: fromBase64Url(kdf.salt),
    userKekSalt: fromBase64Url(kdf.userKekSalt),
    memoryKiB: kdf.memoryKiB,
    iterations: kdf.iterations,
    parallelism: kdf.parallelism,
  })).key
}

/**
 * The one spelling new keys are derived from. Devices deliver the same visible text composed or decomposed,
 * and Argon2id only sees bytes. Only canonical equivalents are folded: full-width and half-width stay different.
 */
export function canonicalPassphrase(passphrase: string): string {
  return passphrase.normalize('NFC')
}

/**
 * Derives the user KEK that opens `wrapped`, trying the text as typed and then its composed and decomposed
 * spellings, because earlier releases derived keys from whatever the device delivered. When none opens it the
 * key for the typed text is returned, so the caller's own unwrap reports the failure as it always has.
 */
export async function deriveUserKekForWrap(
  passphrase: string,
  keyFileSecret: Uint8Array,
  kdf: KdfParameters,
  wrapped: WrappedSpaceKey | undefined,
  vaultId: string,
): Promise<Uint8Array> {
  const typed = await deriveUserKekFromMetadata(passphrase, keyFileSecret, kdf)
  const spellings = new Set([canonicalPassphrase(passphrase), passphrase.normalize('NFD')])
  spellings.delete(passphrase)
  if (!wrapped || spellings.size === 0 || await opensWrap(wrapped, typed, vaultId)) return typed
  for (const spelling of spellings) {
    const candidate = await deriveUserKekFromMetadata(spelling, keyFileSecret, kdf)
    if (await opensWrap(wrapped, candidate, vaultId)) {
      typed.fill(0)
      return candidate
    }
    candidate.fill(0)
  }
  return typed
}

async function opensWrap(wrapped: WrappedSpaceKey, userKek: Uint8Array, vaultId: string): Promise<boolean> {
  try {
    (await unwrapSpaceKey(wrapped, userKek, vaultId)).fill(0)
    return true
  } catch {
    return false
  }
}

/** The user's own wrapper in an envelope, when there is one. */
export function userWrapOf(envelope: VaultEnvelope, userId: string): WrappedSpaceKey | undefined {
  return envelope.wrappedKeys.find((key) => key.recipientType === 'user' && key.recipientId === userId)
}

/** Selects the current user's KDF without changing the legacy envelope-wide fallback. */
export function userKdfForEnvelope(envelope: VaultEnvelope, userId: string): KdfParameters {
  const wrapped = userWrapOf(envelope, userId)
  if (!wrapped) throw new Error(t('この利用者の鍵が見つかりません。'))
  return wrapped.kdf ?? envelope.kdf
}

export function generateSpaceDek(): Uint8Array {
  return randomBytes(32)
}

export function generateOrganizationManagementKey(): Uint8Array {
  return randomBytes(32)
}

async function importAesKey(key: Uint8Array, usages: KeyUsage[]): Promise<CryptoKey> {
  assert32ByteKey(key, 'AES key')
  return crypto.subtle.importKey('raw', key as BufferSource, { name: 'AES-GCM' }, false, usages)
}

export type VaultWrappingKey = Uint8Array | CryptoKey

export function isLiveVaultWrappingKey(key: VaultWrappingKey): boolean {
  return key instanceof Uint8Array ? isLiveKeyBuffer(key) : key.type === 'secret' && !key.extractable &&
    key.algorithm.name === 'AES-GCM' && (key.algorithm as AesKeyAlgorithm).length === 256
}

export function importVaultWrappingKey(key: Uint8Array): Promise<CryptoKey> {
  if (!isLiveKeyBuffer(key)) throw new Error('Invalid vault wrapping key')
  return importAesKey(key, ['encrypt', 'decrypt'])
}

function keyWrapAad(vaultId: string, recipientType: WrappedSpaceKey['recipientType'], recipientId: string): Uint8Array {
  return utf8(`1\0${vaultId}\0space-key\0${recipientType}\0${recipientId}`)
}

export async function wrapSpaceKey(
  spaceDek: Uint8Array,
  wrappingKey: VaultWrappingKey,
  recipientType: WrappedSpaceKey['recipientType'],
  recipientId: string,
  vaultId: string,
): Promise<WrappedSpaceKey> {
  assert32ByteKey(spaceDek, 'Space DEK')
  const iv = randomBytes(12)
  const ciphertext = new Uint8Array(await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv: iv as BufferSource, additionalData: keyWrapAad(vaultId, recipientType, recipientId) as BufferSource },
    wrappingKey instanceof Uint8Array ? await importAesKey(wrappingKey, ['encrypt']) : wrappingKey,
    spaceDek as BufferSource,
  ))
  return { recipientType, recipientId, algorithm: 'AES-GCM', iv: toBase64Url(iv), ciphertext: toBase64Url(ciphertext) }
}

export async function unwrapSpaceKey(
  wrappedKey: WrappedSpaceKey,
  wrappingKey: VaultWrappingKey,
  vaultId: string,
): Promise<Uint8Array> {
  try {
    if (wrappedKey.algorithm !== 'AES-GCM') throw new Error('Unsupported algorithm')
    const result = new Uint8Array(await crypto.subtle.decrypt(
      {
        name: 'AES-GCM',
        iv: fromBase64Url(wrappedKey.iv) as BufferSource,
        additionalData: keyWrapAad(vaultId, wrappedKey.recipientType, wrappedKey.recipientId) as BufferSource,
      },
      wrappingKey instanceof Uint8Array ? await importAesKey(wrappingKey, ['decrypt']) : wrappingKey,
      fromBase64Url(wrappedKey.ciphertext) as BufferSource,
    ))
    assert32ByteKey(result, 'Unwrapped Space DEK')
    return result
  } catch {
    throw new VaultCryptoError()
  }
}

/** What a wrapped management key is bound to in place of a vault id. */
export function managementWrapContext(organizationId: string): string {
  return `organization:${organizationId}`
}

export async function wrapOrganizationManagementKey(
  organizationManagementKey: Uint8Array,
  ownerUserKek: VaultWrappingKey,
  ownerUserId: string,
  organizationId: string,
): Promise<WrappedSpaceKey> {
  return wrapSpaceKey(organizationManagementKey, ownerUserKek, 'user', ownerUserId, managementWrapContext(organizationId))
}

export async function unwrapOrganizationManagementKey(
  wrappedKey: WrappedSpaceKey,
  ownerUserKek: VaultWrappingKey,
  organizationId: string,
): Promise<Uint8Array> {
  return unwrapSpaceKey(wrappedKey, ownerUserKek, managementWrapContext(organizationId))
}

function assertCanonicalKdfSalt(value: string, byteLength: number): void {
  if (typeof value !== 'string' || value.length !== Math.ceil(byteLength * 4 / 3)) {
    throw new Error('Invalid KDF salt length')
  }
  const bytes = fromBase64Url(value)
  if (bytes.length !== byteLength || toBase64Url(bytes) !== value) throw new Error('Invalid KDF salt encoding')
}

function payloadAad(formatVersion: VaultEnvelope['formatVersion'], vaultId: string, spaceId: string, kdf: KdfParameters): Uint8Array {
  if (formatVersion === 1) return utf8(`1\0${vaultId}\0vault-payload`)
  if (formatVersion !== 2) throw new Error('Unsupported envelope version')
  if (typeof vaultId !== 'string' || vaultId.length === 0 || typeof spaceId !== 'string' || spaceId.length === 0) {
    throw new Error('Invalid vault identity')
  }
  if (kdf.name !== 'argon2id' || Object.keys(kdf).length !== 6) throw new Error('Invalid KDF parameters')
  assertCanonicalKdfSalt(kdf.salt, 16)
  assertCanonicalKdfSalt(kdf.userKekSalt, 32)
  assertKdfParameters(kdf.memoryKiB, kdf.iterations, kdf.parallelism)
  return utf8(JSON.stringify([
    'key-vault-envelope/payload', formatVersion, vaultId, spaceId, kdf.name, kdf.salt, kdf.userKekSalt,
    kdf.memoryKiB, kdf.iterations, kdf.parallelism,
  ]))
}

async function payloadHash(iv: Uint8Array, ciphertext: Uint8Array): Promise<string> {
  return toBase64Url(await sha256(concatBytes(utf8('Key Vault payload hash v1\0'), iv, ciphertext)))
}

export async function encryptVaultDocument(
  document: VaultDocument,
  spaceDek: Uint8Array,
  wrappedKeys: WrappedSpaceKey[],
  kdf: KdfParameters,
  formatVersion: VaultEnvelope['formatVersion'] = 1,
): Promise<VaultEnvelope> {
  if (document.schemaVersion !== 1) throw new Error('Unsupported vault document schema')
  const { vaultId, spaceId } = document
  const envelopeKdf = { ...kdf }
  const aad = payloadAad(formatVersion, vaultId, spaceId, envelopeKdf)
  const iv = randomBytes(12)
  const plaintext = utf8(JSON.stringify(document))
  try {
    const ciphertext = new Uint8Array(await crypto.subtle.encrypt(
      { name: 'AES-GCM', iv: iv as BufferSource, additionalData: aad as BufferSource },
      await importAesKey(spaceDek, ['encrypt']),
      plaintext as BufferSource,
    ))
    return {
      format: 'key-vault-envelope',
      formatVersion,
      vaultId,
      spaceId,
      kdf: envelopeKdf,
      wrappedKeys: wrappedKeys.map((key) => ({ ...key })),
      payload: { algorithm: 'AES-GCM', iv: toBase64Url(iv), ciphertext: toBase64Url(ciphertext) },
      payloadHash: await payloadHash(iv, ciphertext),
    }
  } finally {
    plaintext.fill(0)
  }
}

export async function decryptVaultEnvelope(envelope: VaultEnvelope, spaceDek: Uint8Array): Promise<VaultDocument> {
  try {
    if (
      envelope.format !== 'key-vault-envelope' ||
      envelope.payload.algorithm !== 'AES-GCM'
    ) throw new Error('Unsupported envelope')
    const aad = payloadAad(envelope.formatVersion, envelope.vaultId, envelope.spaceId, envelope.kdf)
    const iv = fromBase64Url(envelope.payload.iv)
    if (iv.length !== 12) throw new Error('Invalid IV')
    const ciphertext = fromBase64Url(envelope.payload.ciphertext)
    if (await payloadHash(iv, ciphertext) !== envelope.payloadHash) throw new Error('Payload hash mismatch')
    const plaintext = new Uint8Array(await crypto.subtle.decrypt(
      { name: 'AES-GCM', iv: iv as BufferSource, additionalData: aad as BufferSource },
      await importAesKey(spaceDek, ['decrypt']),
      ciphertext as BufferSource,
    ))
    try {
      const document = JSON.parse(decodeUtf8(plaintext)) as VaultDocument
      if (document.schemaVersion !== 1 || document.vaultId !== envelope.vaultId || document.spaceId !== envelope.spaceId) {
        throw new Error('Envelope identity mismatch')
      }
      return document
    } finally {
      plaintext.fill(0)
    }
  } catch {
    throw new VaultCryptoError()
  }
}
