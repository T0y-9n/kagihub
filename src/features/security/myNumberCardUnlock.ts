import { invoke, isTauri } from '@tauri-apps/api/core'
import { fromBase64Url, randomBytes, sha256, toBase64Url, utf8 } from '../../core'
import { requestMyNumberCardDevice } from '../../integrations/browserExtension'
import { t } from '../../i18n/translate'
import {
  deriveVerifiedLocalUserKek,
  unlockLocalVaultWithUserKek,
  type LocalVaultUnlockTarget,
  UserKekMismatchError,
} from '../../storage/vaultPersistence'

/**
 * My Number card slot: a second way into the vault, like a YubiKey, that opens with the card and its 4-digit
 * user-authentication certificate PIN instead of the passphrase and key file.
 *
 * The card's JPKI user-authentication private key never leaves the chip and signs only after the PIN.
 * KagiHub asks it to sign a challenge of its own (bound to this vault and user). RSA PKCS#1 v1.5 is
 * deterministic, so the same challenge always gives the same 256 bytes; those bytes (through HKDF) wrap the
 * user KEK with AES-GCM. The signature is checked against the card's public key before it is used, so a
 * wrong card or a broken read is reported as such.
 *
 * Nothing on the card identifies the person here: the 12-digit number is never read, and J-LIS is never asked
 * whether the certificate is still valid (that needs a government licence). The card is only a signing
 * device. Its certificate is renewed about every five years with a new key pair; the card then has to be
 * registered again.
 */
export const MY_NUMBER_CARD_STORAGE_PREFIX = 'key-vault.my-number-card.v1.'
export function myNumberCardDeviceUnavailableMessage(): string {
  return t('この端末では Windows の端末保護が使えないため、カードでは解錠できません')
}
export const MAX_MY_NUMBER_CARDS = 5
const WRAP_KEY_INFO = utf8('key-vault-my-number-card-wrap-key-v1')
/** The card reader signs only messages that start with this, so it cannot be used to log in anywhere else. */
export const MY_NUMBER_CARD_CHALLENGE_PREFIX = 'key-vault-my-number-card-challenge-v1'
const RECORD_AAD_PREFIX = 'key-vault-my-number-card-record-v1'
const TOKEN_PATTERN = /^[A-Za-z0-9_-]+$/u
const UUID_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/iu

export interface MyNumberCardEntryV1 {
  /** base64url SHA-256 of the card key's SubjectPublicKeyInfo; changes when the certificate is renewed. */
  cardId: string
  label: string
  createdAt: string
  lastUsedAt?: string
  challenge: string
  publicKey: string
  iv: string
  wrappedKey: string
  /** Presence marks a device-protected entry. A record may hold both versions during migration. */
  deviceSecret?: string
}

export interface MyNumberCardRecordV1 {
  version: 1
  vaultId: string
  userId: string
  cards: MyNumberCardEntryV1[]
}

/** What the security settings show about each card; never the wrapped key or the challenge. */
export interface MyNumberCardSummary {
  cardId: string
  label: string
  createdAt: string
  lastUsedAt?: string
}

/** The card reader as the app reaches it (the desktop app directly, the browser through the extension). */
export interface MyNumberCardReader {
  /** The user-authentication certificate (DER). Reading it needs no PIN. */
  certificate(): Promise<Uint8Array>
  /**
   * Verifies the PIN and signs SHA-256 of a Key Vault challenge message with the user-authentication key. The reader
   * refuses any message that does not start with MY_NUMBER_CARD_CHALLENGE_PREFIX.
   */
  sign(message: Uint8Array, pin: string): Promise<{ signature: Uint8Array; certificate: Uint8Array }>
  /** The PIN is typed where the card is (an iPhone reading it over NFC); the PC does not ask for it. */
  pinOnPhone?: true
}

export type MyNumberCardReaderErrorCode = 'NO_READER' | 'NO_CARD' | 'NOT_JPKI' | 'PIN_WRONG' | 'PIN_LOCKED' | 'PIN_LAST_ATTEMPT' | 'UNSUPPORTED' | 'CARD_ERROR'

/** A failure the reader reported; `triesLeft` comes with PIN_WRONG. */
export class MyNumberCardReaderError extends Error {
  readonly code: MyNumberCardReaderErrorCode
  readonly triesLeft?: number
  constructor(code: MyNumberCardReaderErrorCode, triesLeft?: number, detail?: string) {
    super(myNumberCardReaderMessage(code, triesLeft, detail))
    this.name = 'MyNumberCardReaderError'
    this.code = code
    if (triesLeft !== undefined) this.triesLeft = triesLeft
  }
}

export function myNumberCardReaderMessage(code: MyNumberCardReaderErrorCode, triesLeft?: number, detail?: string): string {
  switch (code) {
    case 'NO_READER': return t('ICカードリーダーが見つかりません。リーダーをつないでから、もう一度試してください。')
    case 'NO_CARD': return t('マイナンバーカードが読み取れません。カードをリーダーに置いてから、もう一度試してください。')
    case 'NOT_JPKI': return t('置かれたカードに利用者証明用電子証明書がありません。マイナンバーカードか確かめてください。')
    case 'PIN_WRONG': return triesLeft === undefined
      ? t('暗証番号が違います。')
      : t('暗証番号が違います。あと {triesLeft} 回間違えるとカードがロックされ、市区町村の窓口での解除が必要になります。', { triesLeft })
    case 'PIN_LAST_ATTEMPT': return t('カードの暗証番号はあと 1 回で使えなくなるため、カードでは開きません。パスフレーズと key ファイルで開けます')
    case 'PIN_LOCKED': return t('暗証番号がロックされています。市区町村の窓口で解除してください（確定申告などにも使えなくなっています）。')
    case 'UNSUPPORTED': return t('この環境ではマイナンバーカードを読めません。Windows のデスクトップアプリで開くか、ブラウザなら鍵ハブ拡張と同じ PC のデスクトップアプリの両方を入れてください。')
    case 'CARD_ERROR': return t('カードとのやり取りに失敗しました{value}。カードを置き直して、もう一度試してください。', { value: detail ? t('（{detail}）', { detail }) : '' })
  }
}

const READER_CODES: readonly MyNumberCardReaderErrorCode[] = ['NO_READER', 'NO_CARD', 'NOT_JPKI', 'PIN_WRONG', 'PIN_LOCKED', 'PIN_LAST_ATTEMPT', 'UNSUPPORTED', 'CARD_ERROR']

/** Turns the reader's error string ("PIN_WRONG:2", "CARD_ERROR:6A82", ...) into a MyNumberCardReaderError. */
export function myNumberCardReaderErrorFromCode(value: unknown): Error {
  const text = typeof value === 'string' ? value : ''
  const [head = '', tail = ''] = text.split(':', 2)
  const code = (READER_CODES as readonly string[]).includes(head) ? head as MyNumberCardReaderErrorCode : 'CARD_ERROR'
  if (code === 'PIN_WRONG') {
    const tries = /^[0-9]$/u.test(tail) ? Number(tail) : undefined
    return new MyNumberCardReaderError(code, tries)
  }
  // Only a status word in hex is shown as detail; anything else from the reader is not echoed to the screen.
  const detail = code === 'CARD_ERROR' && /^[0-9A-F]{4}$/u.test(tail) ? tail : undefined
  return new MyNumberCardReaderError(code, undefined, detail)
}

export class MyNumberCardMismatchError extends Error {
  constructor() {
    super(t('このマイナンバーカードの記録は壊れているか、別の金庫のものです。設定で登録し直してください。'))
    this.name = 'MyNumberCardMismatchError'
  }
}

export class MyNumberCardNotRegisteredError extends Error {
  constructor() {
    super(t('このマイナンバーカードは、この端末に登録されていません。証明書を更新したカードは登録し直しが要ります。パスフレーズと key ファイルで開いてください。'))
    this.name = 'MyNumberCardNotRegisteredError'
  }
}

export class MyNumberCardSignatureError extends Error {
  constructor() {
    super(t('カードの署名を確かめられませんでした。カードを置き直して、もう一度試してください。'))
    this.name = 'MyNumberCardSignatureError'
  }
}

function requireBytes(value: Uint8Array, length: number, name: string): void {
  if (!(value instanceof Uint8Array) || value.length !== length) throw new Error(`${name} must be ${length} bytes`)
}

function requireToken(value: unknown, minLength: number, maxLength: number, name: string): void {
  if (typeof value !== 'string' || !TOKEN_PATTERN.test(value)) throw new Error(`My Number card record ${name} is invalid`)
  const length = fromBase64Url(value).length
  if (length < minLength || length > maxLength) throw new Error(`My Number card record ${name} is invalid`)
}

function validateEntry(entry: MyNumberCardEntryV1): MyNumberCardEntryV1 {
  const allowed = ['cardId', 'label', 'createdAt', 'lastUsedAt', 'challenge', 'publicKey', 'iv', 'wrappedKey', 'deviceSecret']
  if (!entry || typeof entry !== 'object' || Object.keys(entry).some(key => !allowed.includes(key))) throw new Error('My Number card record entry is invalid')
  requireToken(entry.cardId, 32, 32, 'cardId')
  requireToken(entry.challenge, 32, 32, 'challenge')
  requireToken(entry.publicKey, 64, 2048, 'publicKey')
  requireToken(entry.iv, 12, 12, 'iv')
  requireToken(entry.wrappedKey, 48, 48, 'wrappedKey')
  if (entry.deviceSecret !== undefined && (typeof entry.deviceSecret !== 'string'
    || entry.deviceSecret.length > 4096 || !/^[A-Za-z0-9+/]+={0,2}$/u.test(entry.deviceSecret))) {
    throw new Error('My Number card device protection record is invalid')
  }
  if (typeof entry.label !== 'string' || entry.label.trim().length === 0 || entry.label.length > 60) throw new Error('My Number card record label is invalid')
  if (!Number.isFinite(Date.parse(entry.createdAt))) throw new Error('My Number card record createdAt is invalid')
  if (entry.lastUsedAt !== undefined && !Number.isFinite(Date.parse(entry.lastUsedAt))) throw new Error('My Number card record lastUsedAt is invalid')
  return entry
}

function validateRecord(record: MyNumberCardRecordV1): MyNumberCardRecordV1 {
  if (!record || record.version !== 1 || !UUID_PATTERN.test(record.vaultId) || typeof record.userId !== 'string' || record.userId.length === 0) {
    throw new Error('My Number card record is invalid')
  }
  if (!Array.isArray(record.cards) || record.cards.length > MAX_MY_NUMBER_CARDS) throw new Error('My Number card record is invalid')
  record.cards.forEach(validateEntry)
  if (new Set(record.cards.map(entry => entry.cardId)).size !== record.cards.length) throw new Error('My Number card record has a duplicate card')
  return record
}

function concat(...parts: Uint8Array[]): Uint8Array {
  const out = new Uint8Array(parts.reduce((total, part) => total + part.length, 0))
  let offset = 0
  for (const part of parts) { out.set(part, offset); offset += part.length }
  return out
}

/** The bytes the card signs for one entry: bound to this vault and user, then the entry's random challenge. */
export function myNumberCardMessage(target: LocalVaultUnlockTarget, challenge: Uint8Array): Uint8Array {
  requireBytes(challenge, 32, 'Challenge')
  return concat(utf8(`${MY_NUMBER_CARD_CHALLENGE_PREFIX}\0${target.vaultId}\0${target.userId}\0`), challenge)
}

/** Reads one DER TLV at `offset`; returns where its value starts and ends. */
function derElement(bytes: Uint8Array, offset: number): { tag: number; start: number; end: number } {
  if (offset + 2 > bytes.length) throw new Error(t('証明書を読めませんでした。'))
  const tag = bytes[offset]!
  let length = bytes[offset + 1]!
  let start = offset + 2
  if (length & 0x80) {
    const count = length & 0x7f
    if (count === 0 || count > 3 || start + count > bytes.length) throw new Error(t('証明書を読めませんでした。'))
    length = 0
    for (let i = 0; i < count; i += 1) length = (length << 8) | bytes[start + i]!
    start += count
  }
  const end = start + length
  if (end > bytes.length) throw new Error(t('証明書を読めませんでした。'))
  return { tag, start, end }
}

/** The SubjectPublicKeyInfo (DER) of an X.509 certificate: the seventh field of tbsCertificate after the version. */
export function certificatePublicKey(certificate: Uint8Array): Uint8Array {
  const cert = derElement(certificate, 0)
  if (cert.tag !== 0x30) throw new Error(t('証明書を読めませんでした。'))
  const tbs = derElement(certificate, cert.start)
  if (tbs.tag !== 0x30) throw new Error(t('証明書を読めませんでした。'))
  let offset = tbs.start
  const first = derElement(certificate, offset)
  if (first.tag === 0xa0) offset = first.end
  // serialNumber, signature, issuer, validity, subject, then subjectPublicKeyInfo.
  for (let field = 0; field < 5; field += 1) offset = derElement(certificate, offset).end
  const spki = derElement(certificate, offset)
  if (spki.tag !== 0x30 || spki.end > tbs.end) throw new Error(t('証明書を読めませんでした。'))
  return certificate.slice(offset, spki.end)
}

async function cardIdOf(publicKey: Uint8Array): Promise<string> {
  return toBase64Url(await sha256(publicKey))
}

async function verifySignature(publicKey: Uint8Array, message: Uint8Array, signature: Uint8Array): Promise<boolean> {
  try {
    const key = await crypto.subtle.importKey('spki', publicKey as BufferSource, { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, false, ['verify'])
    return await crypto.subtle.verify('RSASSA-PKCS1-v1_5', key, signature as BufferSource, message as BufferSource)
  } catch { return false }
}

function rsaPublicKey(spki: Uint8Array): Uint8Array {
  const sequence = derElement(spki, 0)
  const algorithm = derElement(spki, sequence.start)
  const key = derElement(spki, algorithm.end)
  if (sequence.tag !== 0x30 || sequence.end !== spki.length || algorithm.tag !== 0x30
    || key.tag !== 0x03 || key.end !== sequence.end || spki[key.start] !== 0) {
    throw new MyNumberCardSignatureError()
  }
  return spki.subarray(key.start + 1, key.end)
}

async function deviceOperation(request: object): Promise<Record<string, unknown>> {
  const desktop = isTauri()
  const result = desktop
    ? await invoke<unknown>('my_number_card_device', { request })
    : await requestMyNumberCardDevice(request)
  if (!result || typeof result !== 'object' || (!desktop && !('ok' in result && result.ok === true))) {
    throw new Error(myNumberCardDeviceUnavailableMessage())
  }
  return result as Record<string, unknown>
}

export async function myNumberCardDeviceAvailable(): Promise<boolean> {
  try { return (await deviceOperation({ op: 'status' })).available === true }
  catch { return false }
}

function deviceProof(target: LocalVaultUnlockTarget, entry: Pick<MyNumberCardEntryV1, 'createdAt' | 'challenge' | 'publicKey'>, signature: Uint8Array) {
  return {
    ...target, createdAt: entry.createdAt, challenge: entry.challenge,
    rsaPublicKey: toBase64Url(rsaPublicKey(fromBase64Url(entry.publicKey))), signature: toBase64Url(signature),
  }
}

async function protectRegistration(
  target: LocalVaultUnlockTarget,
  entry: Omit<MyNumberCardEntryV1, 'iv' | 'wrappedKey'>,
  signature: Uint8Array,
  userKey: Uint8Array,
): Promise<MyNumberCardEntryV1> {
  const { wrapped } = await deviceOperation({ op: 'wrap', proof: deviceProof(target, entry, signature), userKey: toBase64Url(userKey) })
  if (!wrapped || typeof wrapped !== 'object' || !('deviceSecret' in wrapped) || typeof wrapped.deviceSecret !== 'string') {
    throw new Error(myNumberCardDeviceUnavailableMessage())
  }
  return validateEntry({ ...entry, ...wrapped } as MyNumberCardEntryV1)
}

function recordAad(vaultId: string, userId: string, cardId: string, createdAt: string): Uint8Array {
  return utf8(`${RECORD_AAD_PREFIX}\0${vaultId}\0${userId}\0${cardId}\0${createdAt}`)
}

async function wrappingKey(signature: Uint8Array, challenge: Uint8Array): Promise<CryptoKey> {
  if (signature.length < 128 || signature.length > 512) throw new MyNumberCardSignatureError()
  const material = await crypto.subtle.importKey('raw', signature as BufferSource, 'HKDF', false, ['deriveKey'])
  return crypto.subtle.deriveKey(
    { name: 'HKDF', hash: 'SHA-256', salt: challenge as BufferSource, info: WRAP_KEY_INFO as BufferSource },
    material,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt'],
  )
}

/** Checks the card's signature over this entry's challenge, then wraps the user KEK under it. */
export async function sealMyNumberCard(input: {
  vaultId: string
  userId: string
  label: string
  challenge: Uint8Array
  publicKey: Uint8Array
  signature: Uint8Array
  userKek: Uint8Array
  createdAt: string
}): Promise<MyNumberCardEntryV1> {
  requireBytes(input.userKek, 32, 'User KEK')
  const target = { vaultId: input.vaultId, userId: input.userId }
  if (!await verifySignature(input.publicKey, myNumberCardMessage(target, input.challenge), input.signature)) throw new MyNumberCardSignatureError()
  const cardId = await cardIdOf(input.publicKey)
  const iv = randomBytes(12)
  const key = await wrappingKey(input.signature, input.challenge)
  const wrappedKey = new Uint8Array(await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv: iv as BufferSource, additionalData: recordAad(input.vaultId, input.userId, cardId, input.createdAt) as BufferSource },
    key,
    input.userKek as BufferSource,
  ))
  return validateEntry({
    cardId, label: input.label.trim(), createdAt: input.createdAt, challenge: toBase64Url(input.challenge),
    publicKey: toBase64Url(input.publicKey), iv: toBase64Url(iv), wrappedKey: toBase64Url(wrappedKey),
  })
}

function findEntry(recordValue: MyNumberCardRecordV1 | null, target: LocalVaultUnlockTarget, cardId: string): { record: MyNumberCardRecordV1; entry: MyNumberCardEntryV1 } {
  if (!recordValue || recordValue.vaultId !== target.vaultId || recordValue.userId !== target.userId) throw new MyNumberCardNotRegisteredError()
  const record = validateRecord(recordValue)
  const entry = record.cards.find(candidate => candidate.cardId === cardId)
  if (!entry) throw new MyNumberCardNotRegisteredError()
  return { record, entry }
}

/** Returns the user KEK. A card not in the record, or a record for another vault or user, is "not registered". */
export async function openMyNumberCard(
  recordValue: MyNumberCardRecordV1 | null,
  target: LocalVaultUnlockTarget,
  cardPublicKey: Uint8Array,
  signature: Uint8Array,
): Promise<Uint8Array> {
  const { record, entry } = findEntry(recordValue, target, await cardIdOf(cardPublicKey))
  const challenge = fromBase64Url(entry.challenge)
  if (!await verifySignature(fromBase64Url(entry.publicKey), myNumberCardMessage(target, challenge), signature)) throw new MyNumberCardSignatureError()
  if (entry.deviceSecret !== undefined) {
    try {
      const answer = await deviceOperation({
        op: 'unwrap', proof: deviceProof(target, entry, signature),
        wrapped: { deviceSecret: entry.deviceSecret, iv: entry.iv, wrappedKey: entry.wrappedKey },
      })
      requireToken(answer.userKey, 32, 32, 'userKey')
      return fromBase64Url(answer.userKey as string)
    } catch { throw new MyNumberCardMismatchError() }
  }
  const key = await wrappingKey(signature, challenge)
  let userKek: Uint8Array
  try {
    userKek = new Uint8Array(await crypto.subtle.decrypt(
      { name: 'AES-GCM', iv: fromBase64Url(entry.iv) as BufferSource, additionalData: recordAad(record.vaultId, record.userId, entry.cardId, entry.createdAt) as BufferSource },
      key,
      fromBase64Url(entry.wrappedKey) as BufferSource,
    ))
  } catch { throw new MyNumberCardMismatchError() }
  requireBytes(userKek, 32, 'User KEK')
  return userKek
}

export function myNumberCardSummaries(record: MyNumberCardRecordV1 | null): MyNumberCardSummary[] {
  return (record?.cards ?? []).map(entry => ({
    cardId: entry.cardId, label: entry.label, createdAt: entry.createdAt,
    ...(entry.lastUsedAt ? { lastUsedAt: entry.lastUsedAt } : {}),
  }))
}

export function readMyNumberCardRecord(vaultId: string, storage: Pick<Storage, 'getItem'> = localStorage): MyNumberCardRecordV1 | null {
  const saved = storage.getItem(MY_NUMBER_CARD_STORAGE_PREFIX + vaultId)
  if (!saved) return null
  return validateRecord(JSON.parse(saved) as MyNumberCardRecordV1)
}

export function saveMyNumberCardRecord(recordValue: MyNumberCardRecordV1, storage: Pick<Storage, 'setItem' | 'removeItem'> = localStorage): void {
  const record = validateRecord(recordValue)
  if (record.cards.length === 0) { storage.removeItem(MY_NUMBER_CARD_STORAGE_PREFIX + record.vaultId); return }
  storage.setItem(MY_NUMBER_CARD_STORAGE_PREFIX + record.vaultId, JSON.stringify(record))
}

/** Adds an entry (or replaces the one for the same card) and keeps the newest first. */
export function withMyNumberCard(record: MyNumberCardRecordV1 | null, target: LocalVaultUnlockTarget, entry: MyNumberCardEntryV1): MyNumberCardRecordV1 {
  const kept = record && record.vaultId === target.vaultId && record.userId === target.userId ? record.cards : []
  const cards = [validateEntry(entry), ...kept.filter(candidate => candidate.cardId !== entry.cardId)]
  if (cards.length > MAX_MY_NUMBER_CARDS) throw new Error(t('マイナンバーカードは {MAX_MY_NUMBER_CARDS} 枚まで登録できます。使わないカードを外してください。', { MAX_MY_NUMBER_CARDS }))
  return validateRecord({ version: 1, vaultId: target.vaultId, userId: target.userId, cards })
}

/** Removing deletes the only wrapped copy of the key for that card on this device. */
export function removeMyNumberCard(vaultId: string, cardId: string, storage: Pick<Storage, 'getItem' | 'setItem' | 'removeItem'> = localStorage): void {
  const record = readMyNumberCardRecord(vaultId, storage)
  if (!record) return
  saveMyNumberCardRecord({ ...record, cards: record.cards.filter(entry => entry.cardId !== cardId) }, storage)
  if (readMyNumberCardRecord(vaultId, storage)?.cards.some(entry => entry.cardId === cardId)) throw new Error(t('マイナンバーカードを外せませんでした。'))
}

/** The user-authentication PIN is exactly 4 digits; full-width digits from a Japanese IME are accepted. */
export function normalizeMyNumberCardPin(value: string): string {
  const pin = value.trim().replace(/[０-９]/gu, digit => String.fromCharCode(digit.charCodeAt(0) - 0xfee0))
  if (!/^[0-9]{4}$/u.test(pin)) throw new Error(t('利用者証明用の暗証番号（数字 4 桁）を入れてください。'))
  return pin
}

/**
 * Checks the main passphrase and key file against the open vault, then has the card sign a fresh challenge and
 * registers it on this device. The PIN goes to the card and is not kept.
 */
export async function registerMyNumberCardForVault(
  passphrase: string,
  keyFile: unknown,
  expectedTarget: LocalVaultUnlockTarget,
  label: string,
  pinValue: string,
  reader: MyNumberCardReader,
  now = new Date(),
): Promise<MyNumberCardSummary[]> {
  const name = label.trim()
  if (!name || name.length > 60) throw new Error(t('カードの名前を 1〜60 文字で入れてください。'))
  if (!await myNumberCardDeviceAvailable()) throw new Error(myNumberCardDeviceUnavailableMessage())
  const pin = reader.pinOnPhone ? '' : normalizeMyNumberCardPin(pinValue)
  let userKek: Uint8Array | undefined
  let signature: Uint8Array | undefined
  try {
    const verified = await deriveVerifiedLocalUserKek(passphrase, keyFile)
    userKek = verified.userKek
    if (verified.target.vaultId !== expectedTarget.vaultId || verified.target.userId !== expectedTarget.userId) {
      throw new Error(t('開いている金庫と解錠情報が一致しません。'))
    }
    const challenge = randomBytes(32)
    const signed = await reader.sign(myNumberCardMessage(expectedTarget, challenge), pin)
    signature = signed.signature
    const publicKey = certificatePublicKey(signed.certificate)
    if (!await verifySignature(publicKey, myNumberCardMessage(expectedTarget, challenge), signature)) throw new MyNumberCardSignatureError()
    const entry = await protectRegistration(expectedTarget, {
      cardId: await cardIdOf(publicKey), label: name, challenge: toBase64Url(challenge),
      publicKey: toBase64Url(publicKey), createdAt: now.toISOString(),
    }, signature, userKek)
    const existing = readMyNumberCardRecord(expectedTarget.vaultId)
    const record = withMyNumberCard(existing, expectedTarget, entry)
    saveMyNumberCardRecord(record)
    return myNumberCardSummaries(record)
  } finally { userKek?.fill(0); signature?.fill(0) }
}

/** Opens the local vault with a registered card and its PIN, and stamps that card with the time it was used. */
export async function unlockWithMyNumberCard(
  target: LocalVaultUnlockTarget,
  pinValue: string,
  reader: MyNumberCardReader,
  now = new Date(),
  unlock: (userKek: Uint8Array) => ReturnType<typeof unlockLocalVaultWithUserKek> = unlockLocalVaultWithUserKek,
): ReturnType<typeof unlockLocalVaultWithUserKek> {
  if (!await myNumberCardDeviceAvailable()) throw new Error(myNumberCardDeviceUnavailableMessage())
  const pin = reader.pinOnPhone ? '' : normalizeMyNumberCardPin(pinValue)
  let record: MyNumberCardRecordV1 | null
  try { record = readMyNumberCardRecord(target.vaultId) } catch { record = null }
  if (!record || record.userId !== target.userId || record.cards.length === 0) throw new MyNumberCardNotRegisteredError()
  // Which card is on the reader decides which challenge to sign; the certificate is readable without the PIN,
  // so an unregistered card never costs a PIN try.
  const cardId = await cardIdOf(certificatePublicKey(await reader.certificate()))
  const { entry } = findEntry(record, target, cardId)
  const signed = await reader.sign(myNumberCardMessage(target, fromBase64Url(entry.challenge)), pin)
  let userKek: Uint8Array | undefined
  try {
    userKek = await openMyNumberCard(record, target, certificatePublicKey(signed.certificate), signed.signature)
    let result: Awaited<ReturnType<typeof unlockLocalVaultWithUserKek>>
    try { result = await unlock(userKek) }
    catch (error) {
      if (error instanceof UserKekMismatchError) throw new Error(t('このマイナンバーカードの記録は、今の金庫の鍵と合いません。設定で登録し直してください。'))
      throw new Error(t('端末内の金庫を開けませんでした。'))
    }
    try {
      const updated = entry.deviceSecret === undefined
        ? await protectRegistration(target, {
          cardId: entry.cardId, label: entry.label, challenge: entry.challenge,
          publicKey: entry.publicKey, createdAt: entry.createdAt,
        }, signed.signature, userKek)
        : entry
      // Re-read after native work, so concurrent removal or key rotation cannot restore a registration.
      const current = readMyNumberCardRecord(target.vaultId)
      if (current?.userId === target.userId && current.cards.some(candidate =>
        candidate.cardId === cardId && JSON.stringify(candidate) === JSON.stringify(entry))) {
        saveMyNumberCardRecord(withMyNumberCard(current, target, { ...updated, lastUsedAt: now.toISOString() }))
      }
    } catch { /* The previous registration stays in place and migration can retry on the next unlock. */ }
    return result
  } finally { userKek?.fill(0); signed.signature.fill(0) }
}
