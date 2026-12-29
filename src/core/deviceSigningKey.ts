import { constantTimeEqual, fromBase64Url, randomBytes, sha256, toBase64Url, utf8 } from './encoding'
import { VaultSignerHolder, zeroizeInPlace } from './deviceIdentity'
import { isIdentityUuid } from './identityUuid'
import { isLiveKeyBuffer } from './liveKey'
import type {
  DeviceLocalSigningKeyRow,
  DeviceLocalStore,
  DeviceLocalUnlockStateRow,
} from '../storage/deviceLocalStore'

const SIGNING_KEY_FIELDS = new Set([
  'schema_version', 'device_id', 'signing_key_id', 'key_generation', 'algorithm',
  'public_key_base64url', 'nonce_base64url', 'encrypted_pkcs8_base64url', 'created_at', 'row_sha256',
])
const UNLOCK_STATE_FIELDS = new Set(['device_id', 'last_unlock_epoch', 'revision', 'row_sha256'])
const HEX_SHA256 = /^[0-9a-f]{64}$/u
const WRAP_INFO = utf8('key-vault/device-signing-key/v1')

export interface PreparedDeviceSigner {
  readonly deviceId: string
  readonly signingKeyId: string
  readonly keyGeneration: number
  readonly publicKeyBase64Url: string
  readonly unlockEpoch: number
}

function exactKeys(row: Record<string, unknown>, allowed: ReadonlySet<string>): boolean {
  const keys = Object.keys(row)
  return keys.length === allowed.size && keys.every((key) => allowed.has(key))
}

function decodeCanonicalBase64Url(value: string, expectedBytes: number): Uint8Array {
  const decoded = fromBase64Url(value)
  if (decoded.length !== expectedBytes || toBase64Url(decoded) !== value) throw new Error('DEVICE_SIGNING_KEY_INVALID')
  return decoded
}

/** Ed25519 SubjectPublicKeyInfo prefix. 12 bytes, then 32-byte raw public key. */
export const ED25519_SPKI_PREFIX = Uint8Array.from([
  0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
])

/**
 * Project a stored Ed25519 SPKI-44 public key to the 32-byte raw form Code:Rei
 * registry `ClientVerifyingKey` accepts. Verifies the SPKI prefix. Does not
 * touch or return private key material.
 */
export function projectVerifiedEd25519Raw32(spkiPublicKeyBase64Url: string): string {
  const spki = decodeCanonicalBase64Url(spkiPublicKeyBase64Url, 44)
  if (!constantTimeEqual(spki.subarray(0, ED25519_SPKI_PREFIX.length), ED25519_SPKI_PREFIX)) {
    throw new Error('DEVICE_SIGNING_KEY_SPKI_INVALID')
  }
  return toBase64Url(spki.subarray(ED25519_SPKI_PREFIX.length))
}

function hex(bytes: Uint8Array): string {
  return [...bytes].map((byte) => byte.toString(16).padStart(2, '0')).join('')
}

function signingRowProjection(row: Omit<DeviceLocalSigningKeyRow, 'row_sha256'>): string {
  return JSON.stringify({
    schema_version: row.schema_version,
    device_id: row.device_id,
    signing_key_id: row.signing_key_id,
    key_generation: row.key_generation,
    algorithm: row.algorithm,
    public_key_base64url: row.public_key_base64url,
    nonce_base64url: row.nonce_base64url,
    encrypted_pkcs8_base64url: row.encrypted_pkcs8_base64url,
    created_at: row.created_at,
  })
}

function unlockStateProjection(row: Omit<DeviceLocalUnlockStateRow, 'row_sha256'>): string {
  return JSON.stringify({
    device_id: row.device_id,
    last_unlock_epoch: row.last_unlock_epoch,
    revision: row.revision,
  })
}

async function rowHash(projection: string): Promise<string> {
  return hex(await sha256(utf8(projection)))
}

async function validateSigningKeyRecord(value: unknown): Promise<DeviceLocalSigningKeyRow> {
  if (!value || typeof value !== 'object' || Array.isArray(value)) throw new Error('DEVICE_SIGNING_KEY_INVALID')
  const row = value as Record<string, unknown>
  if (!exactKeys(row, SIGNING_KEY_FIELDS) || row.schema_version !== 1 ||
      !isIdentityUuid(row.device_id) || !isIdentityUuid(row.signing_key_id) ||
      typeof row.key_generation !== 'number' || !Number.isSafeInteger(row.key_generation) || row.key_generation < 1 ||
      row.algorithm !== 'Ed25519' || typeof row.public_key_base64url !== 'string' ||
      typeof row.nonce_base64url !== 'string' || typeof row.encrypted_pkcs8_base64url !== 'string' ||
      typeof row.created_at !== 'string' || !Number.isFinite(Date.parse(row.created_at)) ||
      new Date(row.created_at).toISOString() !== row.created_at ||
      typeof row.row_sha256 !== 'string' || !HEX_SHA256.test(row.row_sha256)) {
    throw new Error('DEVICE_SIGNING_KEY_INVALID')
  }
  decodeCanonicalBase64Url(row.public_key_base64url, 44)
  decodeCanonicalBase64Url(row.nonce_base64url, 12)
  decodeCanonicalBase64Url(row.encrypted_pkcs8_base64url, 64)
  const record = row as unknown as DeviceLocalSigningKeyRow
  const expected = await rowHash(signingRowProjection(record))
  if (!constantTimeEqual(utf8(expected), utf8(record.row_sha256))) throw new Error('DEVICE_SIGNING_KEY_INVALID')
  return record
}

async function validateUnlockState(value: unknown, deviceId: string): Promise<DeviceLocalUnlockStateRow> {
  if (!value || typeof value !== 'object' || Array.isArray(value)) throw new Error('UNLOCK_STATE_INVALID')
  const row = value as Record<string, unknown>
  if (!exactKeys(row, UNLOCK_STATE_FIELDS) || row.device_id !== deviceId ||
      typeof row.last_unlock_epoch !== 'number' || !Number.isSafeInteger(row.last_unlock_epoch) || row.last_unlock_epoch < 1 ||
      typeof row.revision !== 'number' || !Number.isSafeInteger(row.revision) || row.revision < 1 ||
      typeof row.row_sha256 !== 'string' || !HEX_SHA256.test(row.row_sha256)) {
    throw new Error('UNLOCK_STATE_INVALID')
  }
  const record = row as unknown as DeviceLocalUnlockStateRow
  const expected = await rowHash(unlockStateProjection(record))
  if (!constantTimeEqual(utf8(expected), utf8(record.row_sha256))) throw new Error('UNLOCK_STATE_INVALID')
  return record
}

/**
 * Reject a personal DEK that a concurrent lock has already zeroized.
 *
 * `zeroizeInPlace` wipes the caller's buffer in place, so this argument is a live reference and
 * not a value: it can become 32 zero bytes at any await boundary, including boundaries inside
 * this module. A wrap key derived from an all-zero DEK is reproducible from public inputs alone
 * — the HKDF salt is SHA-256 of the device id and the info string is a constant — so a record
 * wrapped under it is decryptable by anyone who can read the device-local database, and it also
 * supersedes the real key forever, because a signing record that exists is never recreated.
 * Every use of the DEK is therefore guarded immediately before that use, with no await between
 * the check and the use.
 *
 * The zero test scans all 32 bytes and never returns early on the first surviving byte, so the
 * time it takes does not reveal how much of the DEK is still present. The test itself lives only
 * in `liveKey`: the space DEK side (`vaultPersistence`) asks the same question, and **writing it
 * twice by hand allows a state where only one copy gets fixed**.
 */
function requireLivePersonalDek(personalDek: Uint8Array): void {
  if (!isLiveKeyBuffer(personalDek)) throw new Error('DEVICE_SIGNING_KEY_DEK_INVALID')
}

async function deriveWrapKey(personalDek: Uint8Array, deviceId: string): Promise<CryptoKey> {
  // The salt depends only on the public device id, so derive it first and leave no await
  // between the liveness check and the import. `importKey` takes its own copy of the bytes
  // synchronously, before it returns its promise, so a lock cannot wipe the DEK in that gap.
  const salt = await sha256(utf8(deviceId))
  requireLivePersonalDek(personalDek)
  const baseKey = await crypto.subtle.importKey('raw', personalDek as BufferSource, 'HKDF', false, ['deriveBits'])
  const wrapKeyBytes = new Uint8Array(await crypto.subtle.deriveBits(
    { name: 'HKDF', hash: 'SHA-256', salt: salt as BufferSource, info: WRAP_INFO as BufferSource },
    baseKey,
    256,
  ))
  try {
    return await crypto.subtle.importKey('raw', wrapKeyBytes as BufferSource, { name: 'AES-GCM' }, false, ['encrypt', 'decrypt'])
  } finally {
    zeroizeInPlace(wrapKeyBytes)
  }
}

function aad(row: Pick<DeviceLocalSigningKeyRow,
  'device_id' | 'signing_key_id' | 'key_generation' | 'algorithm' | 'public_key_base64url'>): Uint8Array {
  return utf8(JSON.stringify([
    1,
    row.device_id,
    row.signing_key_id,
    row.key_generation,
    row.algorithm,
    row.public_key_base64url,
  ]))
}

async function createRecord(
  deviceId: string,
  personalDek: Uint8Array,
  keyGeneration = 1,
  enrolledKeyPair?: CryptoKeyPair,
): Promise<{
  record: DeviceLocalSigningKeyRow
  pkcs8: Uint8Array
}> {
  // No key material is generated on a dead DEK: the only thing that could be done with the
  // resulting pair is to wrap it under a publicly derivable key.
  requireLivePersonalDek(personalDek)
  const pair = enrolledKeyPair ?? await crypto.subtle.generateKey({ name: 'Ed25519' }, true, ['sign', 'verify'])
  const pkcs8 = new Uint8Array(await crypto.subtle.exportKey('pkcs8', pair.privateKey))
  try {
    const partial = {
      schema_version: 1 as const,
      device_id: deviceId,
      signing_key_id: crypto.randomUUID(),
      key_generation: keyGeneration,
      algorithm: 'Ed25519' as const,
      public_key_base64url: toBase64Url(new Uint8Array(await crypto.subtle.exportKey('spki', pair.publicKey))),
      created_at: new Date().toISOString(),
    }
    return { record: await sealRecord(partial, personalDek, pkcs8), pkcs8 }
  } catch (error) {
    zeroizeInPlace(pkcs8)
    throw error
  }
}

async function sealRecord(
  identity: Omit<DeviceLocalSigningKeyRow, 'nonce_base64url' | 'encrypted_pkcs8_base64url' | 'row_sha256' | 'pending_rewrap'>,
  personalDek: Uint8Array,
  pkcs8: Uint8Array,
): Promise<DeviceLocalSigningKeyRow> {
  const nonce = randomBytes(12)
  const encryptedPkcs8 = new Uint8Array(await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv: nonce as BufferSource, additionalData: aad(identity) as BufferSource },
    await deriveWrapKey(personalDek, identity.device_id),
    pkcs8 as BufferSource,
  ))
  const row = {
    ...identity,
    nonce_base64url: toBase64Url(nonce),
    encrypted_pkcs8_base64url: toBase64Url(encryptedPkcs8),
  }
  return { ...row, row_sha256: await rowHash(signingRowProjection(row)) }
}

async function openRecord(record: DeviceLocalSigningKeyRow, personalDek: Uint8Array): Promise<Uint8Array> {
  try {
    return new Uint8Array(await crypto.subtle.decrypt(
      {
        name: 'AES-GCM',
        iv: fromBase64Url(record.nonce_base64url) as BufferSource,
        additionalData: aad(record) as BufferSource,
      },
      await deriveWrapKey(personalDek, record.device_id),
      fromBase64Url(record.encrypted_pkcs8_base64url) as BufferSource,
    ))
  } catch {
    throw new Error('DEVICE_SIGNING_KEY_INVALID')
  }
}

type SigningKeyRewrapStore = DeviceLocalStore & Required<Pick<DeviceLocalStore, 'compareAndSwapSigningKey'>>

async function readSigningRecord(raw: unknown): Promise<DeviceLocalSigningKeyRow> {
  if (raw && typeof raw === 'object' && !Array.isArray(raw) && 'pending_rewrap' in raw) {
    const { pending_rewrap, ...primary } = raw
    return { ...await validateSigningKeyRecord(primary), pending_rewrap: pending_rewrap as DeviceLocalSigningKeyRow }
  }
  return validateSigningKeyRecord(raw)
}

async function openPendingRecord(record: DeviceLocalSigningKeyRow, dek: Uint8Array) {
  if (!record.pending_rewrap) return undefined
  try {
    const pending = await validateSigningKeyRecord(record.pending_rewrap)
    if (pending.device_id !== record.device_id || pending.signing_key_id !== record.signing_key_id ||
        pending.key_generation !== record.key_generation || pending.public_key_base64url !== record.public_key_base64url ||
        pending.created_at !== record.created_at) return undefined
    return { record: pending, pkcs8: await openRecord(pending, dek) }
  } catch {
    return undefined
  }
}

async function openCurrentSigningKey(
  record: DeviceLocalSigningKeyRow, personalDek: Uint8Array, store?: DeviceLocalStore,
): Promise<Uint8Array> {
  const pending = await openPendingRecord(record, personalDek)
  if (!pending) return openRecord(record, personalDek)
  // The active DEK opened this candidate. A failed cleanup can be retried at
  // the next unlock without blocking signature use or replacing a newer row.
  await store?.compareAndSwapSigningKey?.(record, pending.record).catch(() => false)
  return pending.pkcs8
}

/** Must run under the device signing key write lock until the vault promotion commits. */
export async function stageDeviceSigningKeyRewrap(
  store: SigningKeyRewrapStore, previousDek: Uint8Array, nextDek: Uint8Array,
): Promise<void> {
  const records = await store.listSigningKeys()
  if (records.length === 0) return
  if (records.length !== 1) throw new Error('DEVICE_SIGNING_KEY_MULTIPLE_RECORDS')
  const record = await readSigningRecord(records[0])
  const { pending_rewrap: _pending, nonce_base64url: _nonce, encrypted_pkcs8_base64url: _ciphertext,
    row_sha256: _hash, ...identity } = record
  // A previous rotation can have committed before cleaning up. Preserve whichever
  // record the currently committed vault can open as the new fallback.
  const current = await openPendingRecord(record, previousDek)
  const pkcs8 = current ? current.pkcs8 : await openRecord(record, previousDek)
  try {
    const pending = await sealRecord(identity, nextDek, pkcs8)
    const base = current?.record ?? record
    if (!await store.compareAndSwapSigningKey(record, { ...base, pending_rewrap: pending })) {
      throw new Error('DEVICE_SIGNING_KEY_REWRAP_CONFLICT')
    }
  } finally {
    zeroizeInPlace(pkcs8)
  }
}

/** The caller supplies the DEK from the committed local vault. */
export async function finishDeviceSigningKeyRewrap(
  store: SigningKeyRewrapStore, personalDek: Uint8Array,
): Promise<void> {
  const rows = await store.listSigningKeys()
  if (rows.length !== 1 || !rows[0] || typeof rows[0] !== 'object' || !('pending_rewrap' in rows[0])) return
  const record = await readSigningRecord(rows[0])
  zeroizeInPlace(await openCurrentSigningKey(record, personalDek, store))
}

export async function signWithEnrolledDeviceKey(
  store: DeviceLocalStore,
  personalDek: Uint8Array,
  deviceId: string,
  message: Uint8Array | ((generation: number) => Uint8Array),
): Promise<string | null> {
  const records = await store.listSigningKeys()
  if (records.length === 0) return null
  if (records.length !== 1) throw new Error('DEVICE_SIGNING_KEY_MULTIPLE_RECORDS')
  const record = await readSigningRecord(records[0])
  if (record.device_id !== deviceId) throw new Error('DEVICE_SIGNING_KEY_BINDING_MISMATCH')
  const signedBytes = typeof message === 'function' ? message(record.key_generation) : message
  const pkcs8 = await openCurrentSigningKey(record, personalDek)
  let signer: CryptoKey
  try {
    requireLivePersonalDek(personalDek)
    signer = await crypto.subtle.importKey('pkcs8', pkcs8 as BufferSource, 'Ed25519', false, ['sign'])
  } finally {
    zeroizeInPlace(pkcs8)
  }
  requireLivePersonalDek(personalDek)
  const signature = await crypto.subtle.sign('Ed25519', signer, signedBytes as BufferSource)
  requireLivePersonalDek(personalDek)
  return toBase64Url(new Uint8Array(signature))
}

async function reserveUnlockEpoch(store: DeviceLocalStore, deviceId: string): Promise<number> {
  const raw = await store.getUnlockState(deviceId)
  if (raw === undefined) throw new Error('UNLOCK_STATE_INVALID')
  const previous = await validateUnlockState(raw, deviceId)
  if (previous.last_unlock_epoch >= Number.MAX_SAFE_INTEGER || previous.revision >= Number.MAX_SAFE_INTEGER) {
    throw new Error('UNLOCK_STATE_EXHAUSTED')
  }
  const withoutHash = {
    device_id: deviceId,
    last_unlock_epoch: previous.last_unlock_epoch + 1,
    revision: previous.revision + 1,
  }
  const next = { ...withoutHash, row_sha256: await rowHash(unlockStateProjection(withoutHash)) }
  if (!await store.compareAndSwapUnlockState(deviceId, previous, next)) throw new Error('UNLOCK_STATE_CAS_CONFLICT')
  return next.last_unlock_epoch
}

function requireMayUnlock(mayUnlock: () => boolean): void {
  if (!mayUnlock()) throw new Error('DEVICE_SIGNING_KEY_SUPERSEDED')
}

/**
 * The device id this installation's signing key is bound to, for **attribution only**.
 *
 * This is the value `prepareDeviceSigner` received as `currentDeviceId` and stored in the record.
 * It comes from **the device id held by the server's registry** (`current.id` of `listOwnDevices`).
 * Revocation and the attestation `deviceId` use the same value, so **records, proofs and revocations
 * match on one id**. Do not mint another UUID here: an id that is in no revocation list and no proof
 * would appear only in records, and **the device could never be identified afterwards**.
 *
 * **Not a single byte of secret is returned**, only a public identifier.
 *
 * When it cannot be determined this returns `null` instead of throwing. It is only a read for recording
 * who wrote something, **not a security gate**. The gate is `prepareDeviceSigner`, which stops signing
 * when the record is missing, corrupt or duplicated. Repeating that judgment here would **spread the
 * same validation over two places** and turn a damaged signing key into "the vault cannot be saved".
 * Callers treat `null` as "author unknown".
 */
export async function readBoundDeviceId(store: DeviceLocalStore): Promise<string | null> {
  try {
    const records = await store.listSigningKeys()
    if (records.length !== 1) return null
    return (await readSigningRecord(records[0])).device_id
  } catch {
    return null
  }
}

export async function readDeviceSigningPublicKey(store: DeviceLocalStore, deviceId: string):
  Promise<Pick<PreparedDeviceSigner, 'deviceId' | 'signingKeyId' | 'keyGeneration' | 'publicKeyBase64Url'>> {
  const rows = await store.listSigningKeys()
  if (rows.length !== 1) throw new Error('DEVICE_SIGNING_KEY_UNAVAILABLE')
  const row = await readSigningRecord(rows[0])
  if (row.device_id !== deviceId) throw new Error('DEVICE_SIGNING_KEY_BINDING_MISMATCH')
  return { deviceId, signingKeyId: row.signing_key_id, keyGeneration: row.key_generation, publicKeyBase64Url: row.public_key_base64url }
}

/**
 * Opens the installation-local key after durably reserving a fresh unlock epoch.
 * No plaintext private-key bytes or derived wrap key are persisted or returned.
 */
export async function prepareDeviceSigner(
  holder: VaultSignerHolder,
  store: DeviceLocalStore,
  personalDek: Uint8Array,
  currentDeviceId: string,
  mayUnlock: () => boolean = () => true,
  enrolledKeyPair?: CryptoKeyPair,
): Promise<PreparedDeviceSigner> {
  if (!isIdentityUuid(currentDeviceId)) throw new Error('DEVICE_ID_INVALID')
  const records = await store.listSigningKeys()
  if (records.length > 1) throw new Error('DEVICE_SIGNING_KEY_MULTIPLE_RECORDS')

  let record: DeviceLocalSigningKeyRow
  let pkcs8: Uint8Array
  let unlockEpoch: number
  if (records.length === 0) {
    requireMayUnlock(mayUnlock)
    const created = await createRecord(currentDeviceId, personalDek, 1, enrolledKeyPair)
    record = created.record
    pkcs8 = created.pkcs8
    try {
      const initialWithoutHash = { device_id: currentDeviceId, last_unlock_epoch: 1, revision: 1 }
      const initialUnlockState = {
        ...initialWithoutHash,
        row_sha256: await rowHash(unlockStateProjection(initialWithoutHash)),
      }
      // Last gate before the only durable write on this path. Both facts are re-read here from
      // their live sources, not from anything captured when this function was entered: the lock
      // can land at any of the awaits above, and lock lifecycle and DEK zeroization are two
      // separate signals that are not guaranteed to arrive in a fixed order. A record written
      // after either of them would be both readable from public inputs and impossible to
      // replace, so neither check may be skipped on the strength of the other.
      requireMayUnlock(mayUnlock)
      requireLivePersonalDek(personalDek)
      if (!await store.initialize(record, initialUnlockState, personalDek)) throw new Error('DEVICE_LOCAL_INITIALIZATION_CONFLICT')
      unlockEpoch = 1
    } catch (error) {
      zeroizeInPlace(pkcs8)
      throw error
    }
  } else {
    record = await readSigningRecord(records[0])
    if (record.device_id !== currentDeviceId) throw new Error('DEVICE_SIGNING_KEY_BINDING_MISMATCH')
    if (enrolledKeyPair) {
      const publicKey = toBase64Url(new Uint8Array(await crypto.subtle.exportKey('spki', enrolledKeyPair.publicKey)))
      if (record.public_key_base64url !== publicKey || record.key_generation !== 1) {
        throw new Error('DEVICE_SIGNING_KEY_BINDING_MISMATCH')
      }
    }
    pkcs8 = await openCurrentSigningKey(record, personalDek, store)
    try {
      unlockEpoch = await reserveUnlockEpoch(store, currentDeviceId)
    } catch (error) {
      zeroizeInPlace(pkcs8)
      throw error
    }
  }
  if (!mayUnlock()) {
    zeroizeInPlace(pkcs8)
    throw new Error('DEVICE_SIGNING_KEY_SUPERSEDED')
  }
  await holder.unlock(pkcs8, unlockEpoch)
  return {
    deviceId: record.device_id,
    signingKeyId: record.signing_key_id,
    keyGeneration: record.key_generation,
    publicKeyBase64Url: record.public_key_base64url,
    unlockEpoch,
  }
}

/**
 * Explicitly replaces this device's signing key and advances both key generation and unlock epoch.
 * The caller must only invoke this from a user action after a verified registry binding mismatch.
 */
export async function rotateDeviceSigner(
  holder: VaultSignerHolder,
  store: DeviceLocalStore,
  personalDek: Uint8Array,
  prepared: PreparedDeviceSigner,
  nextKeyGeneration: number,
  mayRotate: () => boolean = () => true,
): Promise<PreparedDeviceSigner> {
  if (!Number.isSafeInteger(nextKeyGeneration) || nextKeyGeneration <= prepared.keyGeneration) {
    throw new Error('DEVICE_SIGNING_KEY_ROTATION_GENERATION_INVALID')
  }
  const records = await store.listSigningKeys()
  if (records.length !== 1) throw new Error('DEVICE_SIGNING_KEY_ROTATION_STATE_INVALID')
  const current = await readSigningRecord(records[0])
  if (current.device_id !== prepared.deviceId || current.signing_key_id !== prepared.signingKeyId ||
      current.key_generation !== prepared.keyGeneration || current.public_key_base64url !== prepared.publicKeyBase64Url) {
    throw new Error('DEVICE_SIGNING_KEY_ROTATION_STATE_INVALID')
  }
  const rawUnlock = await store.getUnlockState(prepared.deviceId)
  const unlock = await validateUnlockState(rawUnlock, prepared.deviceId)
  if (unlock.last_unlock_epoch !== prepared.unlockEpoch || unlock.last_unlock_epoch >= Number.MAX_SAFE_INTEGER ||
      unlock.revision >= Number.MAX_SAFE_INTEGER) {
    throw new Error('DEVICE_SIGNING_KEY_ROTATION_STATE_INVALID')
  }
  requireMayUnlock(mayRotate)
  requireLivePersonalDek(personalDek)
  const created = await createRecord(prepared.deviceId, personalDek, nextKeyGeneration)
  const nextUnlockWithoutHash = {
    device_id: prepared.deviceId,
    last_unlock_epoch: unlock.last_unlock_epoch + 1,
    revision: unlock.revision + 1,
  }
  const nextUnlock = {
    ...nextUnlockWithoutHash,
    row_sha256: await rowHash(unlockStateProjection(nextUnlockWithoutHash)),
  }
  try {
    requireMayUnlock(mayRotate)
    requireLivePersonalDek(personalDek)
    if (!await store.rotateSigningKey(current, unlock, created.record, nextUnlock, personalDek)) {
      throw new Error('DEVICE_SIGNING_KEY_ROTATION_CONFLICT')
    }
    if (!mayRotate()) throw new Error('DEVICE_SIGNING_KEY_SUPERSEDED')
    await holder.unlock(created.pkcs8, nextUnlock.last_unlock_epoch)
  } catch (error) {
    zeroizeInPlace(created.pkcs8)
    throw error
  }
  return {
    deviceId: created.record.device_id,
    signingKeyId: created.record.signing_key_id,
    keyGeneration: created.record.key_generation,
    publicKeyBase64Url: created.record.public_key_base64url,
    unlockEpoch: nextUnlock.last_unlock_epoch,
  }
}

/** Rebind the installation after the server accepts the replacement device. */
export async function replaceRecoveredDeviceSigner(
  store: DeviceLocalStore,
  personalDek: Uint8Array,
  previousDeviceId: string | null,
  replacementDeviceId: string,
): Promise<void> {
  if (!isIdentityUuid(replacementDeviceId) || replacementDeviceId === previousDeviceId) {
    throw new Error('DEVICE_SIGNING_KEY_RECOVERY_BINDING_INVALID')
  }
  const records = await store.listSigningKeys()
  if (records.length > 1) throw new Error('DEVICE_SIGNING_KEY_MULTIPLE_RECORDS')
  if (records.length === 0) {
    const holder = new VaultSignerHolder()
    try {
      await prepareDeviceSigner(holder, store, personalDek, replacementDeviceId)
    } finally {
      holder.clear()
    }
    return
  }

  const current = await readSigningRecord(records[0])
  if (current.device_id === replacementDeviceId) return
  if (current.device_id !== previousDeviceId) throw new Error('DEVICE_SIGNING_KEY_RECOVERY_BINDING_INVALID')
  const unlock = await validateUnlockState(await store.getUnlockState(current.device_id), current.device_id)
  if (unlock.last_unlock_epoch >= Number.MAX_SAFE_INTEGER || unlock.revision >= Number.MAX_SAFE_INTEGER) {
    throw new Error('DEVICE_SIGNING_KEY_RECOVERY_BINDING_INVALID')
  }
  const state = { device_id: replacementDeviceId, last_unlock_epoch: unlock.last_unlock_epoch + 1, revision: unlock.revision + 1 }
  const nextUnlock = { ...state, row_sha256: await rowHash(unlockStateProjection(state)) }
  const created = await createRecord(replacementDeviceId, personalDek, 1)
  try {
    requireLivePersonalDek(personalDek)
    if (!await store.rotateSigningKey(current, unlock, created.record, nextUnlock, personalDek)) {
      throw new Error('DEVICE_SIGNING_KEY_ROTATION_CONFLICT')
    }
  } finally {
    zeroizeInPlace(created.pkcs8)
  }
}
