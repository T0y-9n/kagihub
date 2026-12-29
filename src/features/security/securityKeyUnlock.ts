import { fromBase64Url, randomBytes, toBase64Url, utf8 } from '../../core'
import {
  deriveVerifiedLocalUserKek,
  unlockLocalVaultWithUserKek,
  type LocalVaultUnlockTarget,
  UserKekMismatchError,
} from '../../storage/vaultPersistence'
import { t } from '../../i18n/translate.ts'

/**
 * Security key slot (YubiKey 5 and other FIDO2 keys): a second way into the vault, like Windows Hello, that opens
 * with a touch and the key's own PIN instead of the passphrase and key file.
 *
 * The key's FIDO2 hmac-secret (WebAuthn PRF) turns a random salt into 32 secret bytes that only that physical key
 * can produce. Those bytes (through HKDF) wrap the user KEK with AES-GCM. The credential is not stored on the key
 * (non-discoverable), so the same YubiKey works on any number of PCs: each PC registers it once and keeps its own
 * record in localStorage. User verification is always required, which also keeps the hmac-secret output stable
 * (the key returns different bytes with and without its PIN). Changing the main key clears the record, as it does
 * for Windows Hello and the emergency access code.
 */
export const SECURITY_KEY_STORAGE_PREFIX = 'key-vault.security-key.v1.'
export const MAX_SECURITY_KEYS = 10
const WRAP_KEY_INFO = utf8('key-vault-security-key-wrap-key-v1')
const RECORD_AAD_PREFIX = 'key-vault-security-key-record-v1'
const TOKEN_PATTERN = /^[A-Za-z0-9_-]+$/u
const UUID_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/iu
const WEBAUTHN_TIMEOUT_MS = 120_000

export interface SecurityKeyEntryV1 {
  credentialId: string
  label: string
  createdAt: string
  lastUsedAt?: string
  prfSalt: string
  iv: string
  wrappedKey: string
}

export interface SecurityKeyRecordV1 {
  version: 1
  vaultId: string
  userId: string
  keys: SecurityKeyEntryV1[]
}

/** What the security settings show about each key; never the wrapped key or the salt. */
export interface SecurityKeySummary {
  credentialId: string
  label: string
  createdAt: string
  lastUsedAt?: string
}

export class SecurityKeyMismatchError extends Error {
  constructor() {
    super(t('このセキュリティキーでは開けません。登録した鍵か確かめてください。'))
    this.name = 'SecurityKeyMismatchError'
  }
}

export class SecurityKeyNotRegisteredError extends Error {
  constructor() {
    super(t('この端末にはセキュリティキーが登録されていません。パスフレーズと key ファイルで開いてください。'))
    this.name = 'SecurityKeyNotRegisteredError'
  }
}

export class SecurityKeyPrfUnsupportedError extends Error {
  constructor() {
    super(t('この鍵またはこの環境は hmac-secret（PRF）に対応していません。YubiKey 5 シリーズなど FIDO2 の鍵を使ってください。'))
    this.name = 'SecurityKeyPrfUnsupportedError'
  }
}

function requireBytes(value: Uint8Array, length: number, name: string): void {
  if (!(value instanceof Uint8Array) || value.length !== length) throw new Error(`${name} must be ${length} bytes`)
}

function requireToken(value: unknown, decodedLength: number | null, name: string): void {
  if (typeof value !== 'string' || !TOKEN_PATTERN.test(value)) throw new Error(`Security key record ${name} is invalid`)
  const length = fromBase64Url(value).length
  if (decodedLength === null ? length < 16 || length > 1024 : length !== decodedLength) throw new Error(`Security key record ${name} is invalid`)
}

function validateEntry(entry: SecurityKeyEntryV1): SecurityKeyEntryV1 {
  const allowed = ['credentialId', 'label', 'createdAt', 'lastUsedAt', 'prfSalt', 'iv', 'wrappedKey']
  if (!entry || typeof entry !== 'object' || Object.keys(entry).some(key => !allowed.includes(key))) throw new Error('Security key record entry is invalid')
  requireToken(entry.credentialId, null, 'credentialId')
  requireToken(entry.prfSalt, 32, 'prfSalt')
  requireToken(entry.iv, 12, 'iv')
  requireToken(entry.wrappedKey, 48, 'wrappedKey')
  if (typeof entry.label !== 'string' || entry.label.trim().length === 0 || entry.label.length > 60) throw new Error('Security key record label is invalid')
  if (!Number.isFinite(Date.parse(entry.createdAt))) throw new Error('Security key record createdAt is invalid')
  if (entry.lastUsedAt !== undefined && !Number.isFinite(Date.parse(entry.lastUsedAt))) throw new Error('Security key record lastUsedAt is invalid')
  return entry
}

function validateRecord(record: SecurityKeyRecordV1): SecurityKeyRecordV1 {
  if (!record || record.version !== 1 || !UUID_PATTERN.test(record.vaultId) || typeof record.userId !== 'string' || record.userId.length === 0) {
    throw new Error('Security key record is invalid')
  }
  if (!Array.isArray(record.keys) || record.keys.length > MAX_SECURITY_KEYS) throw new Error('Security key record is invalid')
  record.keys.forEach(validateEntry)
  if (new Set(record.keys.map(entry => entry.credentialId)).size !== record.keys.length) throw new Error('Security key record has a duplicate key')
  return record
}

function recordAad(vaultId: string, userId: string, credentialId: string, createdAt: string): Uint8Array {
  return utf8(`${RECORD_AAD_PREFIX}\0${vaultId}\0${userId}\0${credentialId}\0${createdAt}`)
}

async function wrappingKey(prfOutput: Uint8Array): Promise<CryptoKey> {
  requireBytes(prfOutput, 32, 'PRF output')
  const material = await crypto.subtle.importKey('raw', prfOutput as BufferSource, 'HKDF', false, ['deriveKey'])
  return crypto.subtle.deriveKey(
    { name: 'HKDF', hash: 'SHA-256', salt: new Uint8Array(32) as BufferSource, info: WRAP_KEY_INFO as BufferSource },
    material,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt'],
  )
}

/** Wraps the user KEK under the 32 bytes the security key produced for this entry's salt. */
export async function sealSecurityKey(input: {
  vaultId: string
  userId: string
  credentialId: string
  label: string
  prfSalt: Uint8Array
  prfOutput: Uint8Array
  userKek: Uint8Array
  createdAt: string
}): Promise<SecurityKeyEntryV1> {
  requireBytes(input.userKek, 32, 'User KEK')
  requireBytes(input.prfSalt, 32, 'PRF salt')
  const iv = randomBytes(12)
  const key = await wrappingKey(input.prfOutput)
  const wrappedKey = new Uint8Array(await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv: iv as BufferSource, additionalData: recordAad(input.vaultId, input.userId, input.credentialId, input.createdAt) as BufferSource },
    key,
    input.userKek as BufferSource,
  ))
  return validateEntry({
    credentialId: input.credentialId, label: input.label.trim(), createdAt: input.createdAt,
    prfSalt: toBase64Url(input.prfSalt), iv: toBase64Url(iv), wrappedKey: toBase64Url(wrappedKey),
  })
}

/** Returns the user KEK. A record made for another vault or user, or a key not in it, is "not registered". */
export async function openSecurityKey(
  recordValue: SecurityKeyRecordV1 | null,
  target: LocalVaultUnlockTarget,
  credentialId: string,
  prfOutput: Uint8Array,
): Promise<Uint8Array> {
  if (!recordValue || recordValue.vaultId !== target.vaultId || recordValue.userId !== target.userId) throw new SecurityKeyNotRegisteredError()
  const record = validateRecord(recordValue)
  const entry = record.keys.find(candidate => candidate.credentialId === credentialId)
  if (!entry) throw new SecurityKeyNotRegisteredError()
  const key = await wrappingKey(prfOutput)
  let userKek: Uint8Array
  try {
    userKek = new Uint8Array(await crypto.subtle.decrypt(
      { name: 'AES-GCM', iv: fromBase64Url(entry.iv) as BufferSource, additionalData: recordAad(record.vaultId, record.userId, entry.credentialId, entry.createdAt) as BufferSource },
      key,
      fromBase64Url(entry.wrappedKey) as BufferSource,
    ))
  } catch { throw new SecurityKeyMismatchError() }
  requireBytes(userKek, 32, 'User KEK')
  return userKek
}

export function securityKeySummaries(record: SecurityKeyRecordV1 | null): SecurityKeySummary[] {
  return (record?.keys ?? []).map(entry => ({
    credentialId: entry.credentialId, label: entry.label, createdAt: entry.createdAt,
    ...(entry.lastUsedAt ? { lastUsedAt: entry.lastUsedAt } : {}),
  }))
}

export function readSecurityKeyRecord(vaultId: string, storage: Pick<Storage, 'getItem'> = localStorage): SecurityKeyRecordV1 | null {
  const saved = storage.getItem(SECURITY_KEY_STORAGE_PREFIX + vaultId)
  if (!saved) return null
  return validateRecord(JSON.parse(saved) as SecurityKeyRecordV1)
}

export function saveSecurityKeyRecord(recordValue: SecurityKeyRecordV1, storage: Pick<Storage, 'setItem' | 'removeItem'> = localStorage): void {
  const record = validateRecord(recordValue)
  if (record.keys.length === 0) { storage.removeItem(SECURITY_KEY_STORAGE_PREFIX + record.vaultId); return }
  storage.setItem(SECURITY_KEY_STORAGE_PREFIX + record.vaultId, JSON.stringify(record))
}

/** Adds an entry (or replaces the one for the same credential) and keeps the newest first. */
export function withSecurityKey(record: SecurityKeyRecordV1 | null, target: LocalVaultUnlockTarget, entry: SecurityKeyEntryV1): SecurityKeyRecordV1 {
  const kept = record && record.vaultId === target.vaultId && record.userId === target.userId ? record.keys : []
  const keys = [validateEntry(entry), ...kept.filter(candidate => candidate.credentialId !== entry.credentialId)]
  if (keys.length > MAX_SECURITY_KEYS) throw new Error(t('セキュリティキーは {MAX_SECURITY_KEYS} 本まで登録できます。使わない鍵を外してください。', { MAX_SECURITY_KEYS }))
  return validateRecord({ version: 1, vaultId: target.vaultId, userId: target.userId, keys })
}

/**
 * The stored record with this use stamped on the key, or null when the key is no longer there: waiting for the touch
 * takes a while, and writing the record read before it would bring back a key removed in another window.
 */
export function securityKeyRecordAfterUse(current: SecurityKeyRecordV1 | null, before: SecurityKeyRecordV1, credentialId: string, at: string): SecurityKeyRecordV1 | null {
  const used = JSON.stringify(before.keys.find(entry => entry.credentialId === credentialId))
  if (!current || current.userId !== before.userId || !current.keys.some(entry => JSON.stringify(entry) === used)) return null
  return { ...current, keys: current.keys.map(entry => entry.credentialId === credentialId ? { ...entry, lastUsedAt: at } : entry) }
}

/** Removing deletes the only wrapped copy of the key for that credential on this device. */
export function removeSecurityKey(vaultId: string, credentialId: string, storage: Pick<Storage, 'getItem' | 'setItem' | 'removeItem'> = localStorage): void {
  const record = readSecurityKeyRecord(vaultId, storage)
  if (!record) return
  saveSecurityKeyRecord({ ...record, keys: record.keys.filter(entry => entry.credentialId !== credentialId) }, storage)
  if (readSecurityKeyRecord(vaultId, storage)?.keys.some(entry => entry.credentialId === credentialId)) throw new Error(t('セキュリティキーを外せませんでした。'))
}

/** WebAuthn with the PRF extension needs a secure page and a browser that knows public-key credentials. */
export function securityKeyUnlockAvailable(): boolean {
  return typeof window !== 'undefined' && window.isSecureContext && typeof PublicKeyCredential !== 'undefined' &&
    typeof navigator !== 'undefined' && Boolean(navigator.credentials)
}

interface PrfResults { enabled?: boolean; results?: { first?: ArrayBuffer | ArrayBufferView } }

function prfFirst(credential: PublicKeyCredential): Uint8Array | null {
  const prf = (credential.getClientExtensionResults() as { prf?: PrfResults }).prf
  const first = prf?.results?.first
  if (!first) return null
  const bytes = first instanceof ArrayBuffer ? new Uint8Array(first) : new Uint8Array(first.buffer, first.byteOffset, first.byteLength)
  return new Uint8Array(bytes)
}

/**
 * The assertion for the lock screen's key. It names the key's transports and hints a security key, so Windows
 * goes to the USB/NFC key rather than to a passkey provider (Key-Vault's own included).
 */
export function securityKeyAssertionOptions(
  credentials: { credentialId: string; prfSalt: Uint8Array }[],
  challenge: Uint8Array,
): PublicKeyCredentialRequestOptions {
  const evalByCredential = Object.fromEntries(credentials.map(entry => [entry.credentialId, { first: entry.prfSalt as BufferSource }]))
  return {
    challenge: challenge as BufferSource,
    allowCredentials: credentials.map(entry => ({
      type: 'public-key' as const,
      id: fromBase64Url(entry.credentialId) as BufferSource,
      transports: ['usb', 'nfc'] as AuthenticatorTransport[],
    })),
    userVerification: 'required',
    timeout: WEBAUTHN_TIMEOUT_MS,
    hints: ['security-key'],
    extensions: { prf: { evalByCredential } } as AuthenticationExtensionsClientInputs,
  } as PublicKeyCredentialRequestOptions
}

async function assertWithPrf(credentials: { credentialId: string; prfSalt: Uint8Array }[]): Promise<{ credentialId: string; prfOutput: Uint8Array }> {
  const assertion = await navigator.credentials.get({
    publicKey: securityKeyAssertionOptions(credentials, randomBytes(32)),
  }) as PublicKeyCredential | null
  if (!assertion) throw new Error(t('セキュリティキーの確認が取り消されました。'))
  const prfOutput = prfFirst(assertion)
  if (!prfOutput) throw new SecurityKeyPrfUnsupportedError()
  return { credentialId: toBase64Url(new Uint8Array(assertion.rawId)), prfOutput }
}

/**
 * Makes a new credential on the key and evaluates its PRF for a fresh salt. Some keys only answer PRF during an
 * assertion, so a missing result at creation is followed by one assertion (a second touch).
 */
async function createCredentialWithPrf(label: string): Promise<{ credentialId: string; prfSalt: Uint8Array; prfOutput: Uint8Array }> {
  const prfSalt = randomBytes(32)
  const credential = await navigator.credentials.create({
    publicKey: {
      rp: { name: 'KagiHub' },
      user: { id: randomBytes(16) as BufferSource, name: `KagiHub (${label})`, displayName: `KagiHub (${label})` },
      challenge: randomBytes(32) as BufferSource,
      pubKeyCredParams: [{ type: 'public-key', alg: -7 }, { type: 'public-key', alg: -8 }, { type: 'public-key', alg: -257 }],
      authenticatorSelection: { authenticatorAttachment: 'cross-platform', residentKey: 'discouraged', requireResidentKey: false, userVerification: 'required' },
      attestation: 'none',
      timeout: WEBAUTHN_TIMEOUT_MS,
      hints: ['security-key'],
      extensions: { prf: { eval: { first: prfSalt as BufferSource } } } as AuthenticationExtensionsClientInputs,
    } as PublicKeyCredentialCreationOptions,
  }) as PublicKeyCredential | null
  if (!credential) throw new Error(t('セキュリティキーの登録が取り消されました。'))
  const credentialId = toBase64Url(new Uint8Array(credential.rawId))
  const prf = (credential.getClientExtensionResults() as { prf?: PrfResults }).prf
  if (prf?.enabled === false) throw new SecurityKeyPrfUnsupportedError()
  const atCreation = prfFirst(credential)
  if (atCreation) return { credentialId, prfSalt, prfOutput: atCreation }
  const asserted = await assertWithPrf([{ credentialId, prfSalt }])
  if (asserted.credentialId !== credentialId) throw new Error(t('登録したのと別のセキュリティキーが使われました。もう一度登録してください。'))
  return { credentialId, prfSalt, prfOutput: asserted.prfOutput }
}

/**
 * Checks the main passphrase and key file against the open vault, then registers one more security key on this
 * device. The same key can be registered on each PC it is used with.
 */
export async function registerSecurityKeyForVault(
  passphrase: string,
  keyFile: unknown,
  expectedTarget: LocalVaultUnlockTarget,
  label: string,
  now = new Date(),
): Promise<SecurityKeySummary[]> {
  const name = label.trim()
  if (!name || name.length > 60) throw new Error(t('鍵の名前を 1〜60 文字で入れてください。'))
  let userKek: Uint8Array | undefined
  let prfOutput: Uint8Array | undefined
  try {
    const verified = await deriveVerifiedLocalUserKek(passphrase, keyFile)
    userKek = verified.userKek
    if (verified.target.vaultId !== expectedTarget.vaultId || verified.target.userId !== expectedTarget.userId) {
      throw new Error(t('開いている金庫と解錠情報が一致しません。'))
    }
    let existing: SecurityKeyRecordV1 | null
    try { existing = readSecurityKeyRecord(expectedTarget.vaultId) } catch { existing = null }
    if ((existing?.keys.length ?? 0) >= MAX_SECURITY_KEYS) throw new Error(t('セキュリティキーは {MAX_SECURITY_KEYS} 本まで登録できます。使わない鍵を外してください。', { MAX_SECURITY_KEYS }))
    const created = await createCredentialWithPrf(name)
    prfOutput = created.prfOutput
    const entry = await sealSecurityKey({
      ...expectedTarget, credentialId: created.credentialId, label: name, prfSalt: created.prfSalt,
      prfOutput: created.prfOutput, userKek, createdAt: now.toISOString(),
    })
    const record = withSecurityKey(existing, expectedTarget, entry)
    saveSecurityKeyRecord(record)
    return securityKeySummaries(record)
  } finally { userKek?.fill(0); prfOutput?.fill(0) }
}

/** Opens the local vault with a touch of any registered key and stamps that key with the time it was used. */
export async function unlockWithSecurityKey(
  target: LocalVaultUnlockTarget,
  now = new Date(),
  unlock: (userKek: Uint8Array) => ReturnType<typeof unlockLocalVaultWithUserKek> = unlockLocalVaultWithUserKek,
): ReturnType<typeof unlockLocalVaultWithUserKek> {
  let record: SecurityKeyRecordV1 | null
  try { record = readSecurityKeyRecord(target.vaultId) } catch { record = null }
  if (!record || record.userId !== target.userId || record.keys.length === 0) throw new SecurityKeyNotRegisteredError()
  const asserted = await assertWithPrf(record.keys.map(entry => ({ credentialId: entry.credentialId, prfSalt: fromBase64Url(entry.prfSalt) })))
  let userKek: Uint8Array | undefined
  try {
    userKek = await openSecurityKey(record, target, asserted.credentialId, asserted.prfOutput)
    let result: Awaited<ReturnType<typeof unlockLocalVaultWithUserKek>>
    try { result = await unlock(userKek) }
    catch (error) {
      if (error instanceof UserKekMismatchError) throw new Error(t('このセキュリティキーの記録は、今の金庫の鍵と合いません。設定で登録し直してください。'))
      throw new Error(t('端末内の金庫を開けませんでした。'))
    }
    // The stamp is for the owner to see later; failing to write it must not keep them out.
    try {
      const stamped = securityKeyRecordAfterUse(readSecurityKeyRecord(target.vaultId), record, asserted.credentialId, now.toISOString())
      if (stamped) saveSecurityKeyRecord(stamped)
    } catch { /* shown as not yet used */ }
    return result
  } finally { userKek?.fill(0); asserted.prfOutput.fill(0) }
}
