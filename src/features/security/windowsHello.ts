import { invoke } from '@tauri-apps/api/core'
import { t } from '../../i18n/translate'
import { concatBytes, fromBase64Url, randomBytes, sha256, toBase64Url, utf8 } from '../../core'
import {
  deriveVerifiedLocalUserKek,
  LocalVaultMissingError,
  unlockLocalVaultWithUserKek,
  type LocalVaultUnlockTarget,
  UserKekMismatchError,
} from '../../storage/vaultPersistence'

export const WINDOWS_HELLO_STORAGE_PREFIX = 'key-vault.windows-hello.v1.'
const CHALLENGE_PREFIX = utf8('key-vault-hello-v1')
const WRAP_KEY_INFO = utf8('key-vault-hello-wrap-key-v1')
const RECORD_AAD_PREFIX = 'key-vault-windows-hello-record-v1'
const UUID_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/iu

export interface WindowsHelloRecordV1 {
  version: 1
  vaultId: string
  userId: string
  salt: string
  iv: string
  wrappedKey: string
}

export interface SealWindowsHelloUserKekInput {
  vaultId: string
  userId: string
  salt: Uint8Array
  signature: Uint8Array
  userKek: Uint8Array
}

function recordAad(vaultId: string, userId: string): Uint8Array {
  return utf8(`${RECORD_AAD_PREFIX}\0${vaultId}\0${userId}`)
}

function requireBytes(value: Uint8Array, length: number, name: string): void {
  if (value.length !== length) throw new Error(`${name} must be ${length} bytes`)
}

function validateRecord(record: WindowsHelloRecordV1): WindowsHelloRecordV1 {
  if (record.version !== 1 || !UUID_PATTERN.test(record.vaultId) || !UUID_PATTERN.test(record.userId)) throw new Error('Windows Hello record identity is invalid')
  requireBytes(fromBase64Url(record.salt), 32, 'Windows Hello salt')
  requireBytes(fromBase64Url(record.iv), 12, 'Windows Hello IV')
  requireBytes(fromBase64Url(record.wrappedKey), 48, 'Windows Hello wrapped key')
  return record
}

async function wrappingKey(signature: Uint8Array, salt: Uint8Array): Promise<CryptoKey> {
  if (signature.length === 0) throw new Error('Windows Hello signature is empty')
  requireBytes(salt, 32, 'Windows Hello salt')
  const input = await crypto.subtle.importKey('raw', signature as BufferSource, 'HKDF', false, ['deriveKey'])
  return await crypto.subtle.deriveKey(
    { name: 'HKDF', hash: 'SHA-256', salt: salt as BufferSource, info: WRAP_KEY_INFO as BufferSource },
    input,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt'],
  )
}

export async function createWindowsHelloChallenge(salt: Uint8Array): Promise<Uint8Array> {
  requireBytes(salt, 32, 'Windows Hello salt')
  return await sha256(concatBytes(CHALLENGE_PREFIX, salt))
}

export async function sealWindowsHelloUserKek(input: SealWindowsHelloUserKekInput): Promise<WindowsHelloRecordV1> {
  requireBytes(input.userKek, 32, 'User KEK')
  const iv = randomBytes(12)
  const key = await wrappingKey(input.signature, input.salt)
  const wrappedKey = new Uint8Array(await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv: iv as BufferSource, additionalData: recordAad(input.vaultId, input.userId) as BufferSource },
    key,
    input.userKek as BufferSource,
  ))
  return validateRecord({
    version: 1,
    vaultId: input.vaultId,
    userId: input.userId,
    salt: toBase64Url(input.salt),
    iv: toBase64Url(iv),
    wrappedKey: toBase64Url(wrappedKey),
  })
}

export async function openWindowsHelloUserKek(recordValue: WindowsHelloRecordV1, signature: Uint8Array): Promise<Uint8Array> {
  const record = validateRecord(recordValue)
  const salt = fromBase64Url(record.salt)
  const key = await wrappingKey(signature, salt)
  const userKek = new Uint8Array(await crypto.subtle.decrypt(
    {
      name: 'AES-GCM',
      iv: fromBase64Url(record.iv) as BufferSource,
      additionalData: recordAad(record.vaultId, record.userId) as BufferSource,
    },
    key,
    fromBase64Url(record.wrappedKey) as BufferSource,
  ))
  requireBytes(userKek, 32, 'User KEK')
  return userKek
}

export function readWindowsHelloRecord(vaultId: string, storage: Pick<Storage, 'getItem'> = localStorage): WindowsHelloRecordV1 | null {
  const saved = storage.getItem(WINDOWS_HELLO_STORAGE_PREFIX + vaultId)
  if (!saved) return null
  return validateRecord(JSON.parse(saved) as WindowsHelloRecordV1)
}

export function saveWindowsHelloRecord(recordValue: WindowsHelloRecordV1, storage: Pick<Storage, 'setItem'> = localStorage): void {
  const record = validateRecord(recordValue)
  storage.setItem(WINDOWS_HELLO_STORAGE_PREFIX + record.vaultId, JSON.stringify(record))
}

export function removeWindowsHelloRecord(vaultId: string, storage: Pick<Storage, 'removeItem'> = localStorage): void {
  storage.removeItem(WINDOWS_HELLO_STORAGE_PREFIX + vaultId)
}

export async function windowsHelloAvailable(): Promise<boolean> {
  return await invoke<boolean>('windows_hello_available')
}

export async function enrollWindowsHello(vaultId: string): Promise<void> {
  await invoke('windows_hello_enroll', { vaultId })
}

export async function signWindowsHello(vaultId: string, challenge: Uint8Array): Promise<Uint8Array> {
  return fromBase64Url(await invoke<string>('windows_hello_sign', { vaultId, challenge: Array.from(challenge) }))
}

export async function removeWindowsHello(vaultId: string): Promise<void> {
  await invoke('windows_hello_remove', { vaultId })
}

async function discardWindowsHelloRegistration(vaultId: string): Promise<boolean> {
  let nativeRemoved = true
  try { await removeWindowsHello(vaultId) }
  catch { nativeRemoved = false }
  removeWindowsHelloRecord(vaultId)
  return nativeRemoved
}

export class WindowsHelloTargetMismatchError extends Error {
  constructor() {
    super(t('開いている金庫と解錠情報が一致しません。'))
    this.name = 'WindowsHelloTargetMismatchError'
  }
}

/**
 * The text shown when enabling Windows Hello fails. A Windows status from the native side
 * ("<call> failed (0x...)") is kept, so a Windows Hello failure is not mistaken for a wrong
 * passphrase or key file (the generic text hid 0x80090027). So are the reasons written for the person.
 */
export function windowsHelloEnableErrorMessage(error: unknown): string {
  if (error instanceof WindowsHelloTargetMismatchError || error instanceof LocalVaultMissingError) return error.message
  const text = typeof error === 'string' ? error : error instanceof Error ? error.message : ''
  const status = /^(\w+) failed \((0x[0-9A-F]{8})\)$/u.exec(text)
  if (status) return t('Windows Hello の鍵を作れませんでした（{step} {code}）。', { step: status[1], code: status[2] })
  return t('金庫パスフレーズ、key ファイル、Windows Hello を確認できませんでした。')
}

export async function enableWindowsHelloForVault(
  passphrase: string,
  keyFile: unknown,
  expectedTarget: LocalVaultUnlockTarget,
): Promise<void> {
  let userKek: Uint8Array | undefined
  let salt: Uint8Array | undefined
  let challenge: Uint8Array | undefined
  let signature: Uint8Array | undefined
  let enrolled = false
  try {
    const verified = await deriveVerifiedLocalUserKek(passphrase, keyFile)
    userKek = verified.userKek
    if (verified.target.vaultId !== expectedTarget.vaultId || verified.target.userId !== expectedTarget.userId) {
      throw new WindowsHelloTargetMismatchError()
    }
    await enrollWindowsHello(expectedTarget.vaultId)
    enrolled = true
    salt = randomBytes(32)
    challenge = await createWindowsHelloChallenge(salt)
    signature = await signWindowsHello(expectedTarget.vaultId, challenge)
    saveWindowsHelloRecord(await sealWindowsHelloUserKek({
      vaultId: expectedTarget.vaultId,
      userId: expectedTarget.userId,
      salt,
      signature,
      userKek,
    }))
  } catch (error) {
    if (enrolled) await discardWindowsHelloRegistration(expectedTarget.vaultId)
    throw error
  } finally {
    userKek?.fill(0)
    salt?.fill(0)
    challenge?.fill(0)
    signature?.fill(0)
  }
}

export async function disableWindowsHelloForVault(vaultId: string): Promise<void> {
  if (!await discardWindowsHelloRegistration(vaultId)) throw new Error('WINDOWS_HELLO_KEY_REMOVE_FAILED')
}

export async function unlockWindowsHelloVault(target: LocalVaultUnlockTarget,
  unlock: (userKek: Uint8Array) => ReturnType<typeof unlockLocalVaultWithUserKek> = unlockLocalVaultWithUserKek,
): ReturnType<typeof unlockLocalVaultWithUserKek> {
  let challenge: Uint8Array | undefined
  let signature: Uint8Array | undefined
  let userKek: Uint8Array | undefined
  let record: WindowsHelloRecordV1
  try {
    const saved = readWindowsHelloRecord(target.vaultId)
    if (!saved || saved.vaultId !== target.vaultId || saved.userId !== target.userId) throw new Error('WINDOWS_HELLO_RECORD_INVALID')
    record = saved
  } catch {
    const nativeRemoved = await discardWindowsHelloRegistration(target.vaultId)
    throw new Error(nativeRemoved
      ? t('Windows Hello の記録が壊れていたため消しました。パスフレーズと key ファイルで開いてください。')
      : t('Windows Hello の記録を消しましたが、Windows の鍵を消せませんでした。パスフレーズと key ファイルで開いてください。'))
  }
  try {
    challenge = await createWindowsHelloChallenge(fromBase64Url(record.salt))
    try { signature = await signWindowsHello(target.vaultId, challenge) }
    catch { throw new Error(t('Windows Hello で確認できませんでした。パスフレーズと key ファイルで開いてください。')) }
    try { userKek = await openWindowsHelloUserKek(record, signature) }
    catch {
      const nativeRemoved = await discardWindowsHelloRegistration(target.vaultId)
      throw new Error(nativeRemoved
        ? t('Windows Hello の記録が現在の金庫の鍵と合わないため消しました。パスフレーズと key ファイルで開いてください。')
        : t('Windows Hello の記録を消しましたが、Windows の鍵を消せませんでした。パスフレーズと key ファイルで開いてください。'))
    }
    try { return await unlock(userKek) }
    catch (error) {
      if (!(error instanceof UserKekMismatchError)) {
        throw new Error(t('端末内の金庫を開けませんでした。Windows Hello の記録は残しています。パスフレーズと key ファイルで開いてください。'))
      }
      const nativeRemoved = await discardWindowsHelloRegistration(target.vaultId)
      throw new Error(nativeRemoved
        ? t('Windows Hello の記録が現在の金庫の鍵と合わないため消しました。パスフレーズと key ファイルで開いてください。')
        : t('Windows Hello の記録を消しましたが、Windows の鍵を消せませんでした。パスフレーズと key ファイルで開いてください。'))
    }
  } finally {
    challenge?.fill(0)
    signature?.fill(0)
    userKek?.fill(0)
  }
}

/**
 * Item re-prompt on an open vault: asks Windows Hello again and hands the opened user key to `check`.
 * Unlike the unlock, a failure here never discards the registration; the person can still use the
 * passphrase in the same dialog. The user key is wiped when `check` returns.
 */
export async function confirmWithWindowsHello(target: LocalVaultUnlockTarget, check: (userKek: Uint8Array) => Promise<boolean>): Promise<boolean> {
  const record = readWindowsHelloRecord(target.vaultId)
  if (!record || record.vaultId !== target.vaultId || record.userId !== target.userId) return false
  let challenge: Uint8Array | undefined
  let signature: Uint8Array | undefined
  let userKek: Uint8Array | undefined
  try {
    challenge = await createWindowsHelloChallenge(fromBase64Url(record.salt))
    signature = await signWindowsHello(target.vaultId, challenge)
    userKek = await openWindowsHelloUserKek(record, signature)
    return await check(userKek)
  } catch {
    return false
  } finally {
    challenge?.fill(0)
    signature?.fill(0)
    userKek?.fill(0)
  }
}
