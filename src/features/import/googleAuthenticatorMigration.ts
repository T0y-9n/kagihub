import { base32Encode, TOTP_LIMITS, type TotpAlgorithm, type TotpDigits } from '../../core/totp'
import { draftToEntry } from '../vault/entryDraft'
import { entryField, type SpaceKind, type VaultEntry } from '../vault/types'
import { getFormatLocale, t } from '../../i18n/translate.ts'

const MAX_PAYLOAD_BYTES = 1024 * 1024
const MAX_BATCH_SIZE = 100
const MAX_ACCOUNTS = 10_000
const MAX_TEXT_LENGTH = 200
const MAX_GROUP_DEPTH = 64

export type GoogleAuthenticatorOtpType = 'totp' | 'hotp'

export interface GoogleAuthenticatorAccount {
  id: string
  issuer: string
  account: string
  algorithm: TotpAlgorithm
  digits: TotpDigits
  type: GoogleAuthenticatorOtpType
  uri: string
  batchIndex: number
  position: number
}

export interface GoogleAuthenticatorMigrationPayload {
  version: number
  batchId: string
  batchSize: number
  batchIndex: number
  accounts: GoogleAuthenticatorAccount[]
}

export interface GoogleAuthenticatorMigrationSession {
  batchId: string
  batchSize: number
  scanned: number
  remaining: number
  readIndexes: number[]
  accounts: GoogleAuthenticatorAccount[]
}

export interface GoogleAuthenticatorImportChoice extends GoogleAuthenticatorAccount {
  included: boolean
  targetMode: 'existing' | 'new'
  targetEntryId?: string
  targetTitle?: string
  alreadyPresent: boolean
  replacesExistingOtp: boolean
  space: SpaceKind
}

class ProtobufReader {
  private offset = 0
  private readonly bytes: Uint8Array

  constructor(bytes: Uint8Array) { this.bytes = bytes }

  get done(): boolean { return this.offset === this.bytes.length }

  readTag(): { field: number; wire: number } {
    const tag = this.readVarint()
    if (tag > 0xffffffffn) throw new Error(t('protobufの欄番号が大きすぎます。'))
    const value = Number(tag)
    const field = value >>> 3
    const wire = value & 7
    if (field === 0) throw new Error(t('protobufの欄番号が壊れています。'))
    return { field, wire }
  }

  readVarint(): bigint {
    let value = 0n
    for (let shift = 0n; shift < 70n; shift += 7n) {
      if (this.offset >= this.bytes.length) throw new Error(t('protobufの可変長整数が途中で切れています。'))
      const byte = this.bytes[this.offset++]!
      value |= BigInt(byte & 0x7f) << shift
      if ((byte & 0x80) === 0) {
        if (value > 0xffffffffffffffffn) throw new Error(t('protobufの整数が64ビットを超えています。'))
        return value
      }
    }
    throw new Error(t('protobufの可変長整数が長すぎます。'))
  }

  readBytes(): Uint8Array {
    const length = this.readVarint()
    if (length > BigInt(MAX_PAYLOAD_BYTES)) throw new Error(t('protobufの長さが上限を超えています。'))
    const numeric = Number(length)
    if (numeric > this.bytes.length - this.offset) throw new Error(t('protobufの長さが残りのデータを超えています。'))
    const value = this.bytes.subarray(this.offset, this.offset + numeric)
    this.offset += numeric
    return value
  }

  skip(wire: number, field: number, groupDepth = 0): void {
    if (wire === 0) { this.readVarint(); return }
    if (wire === 1) { this.advance(8); return }
    if (wire === 2) { this.readBytes(); return }
    if (wire === 5) { this.advance(4); return }
    if (wire === 3) {
      if (groupDepth >= MAX_GROUP_DEPTH) throw new Error(t('protobufのgroupの入れ子は{MAX_GROUP_DEPTH}段までです。', { MAX_GROUP_DEPTH }))
      while (!this.done) {
        const nested = this.readTag()
        if (nested.wire === 4) {
          if (nested.field !== field) throw new Error(t('protobufのgroup終端が対応していません。'))
          return
        }
        this.skip(nested.wire, nested.field, groupDepth + 1)
      }
      throw new Error(t('protobufのgroupが閉じられていません。'))
    }
    throw new Error(t('protobufのwire種類{wire}を読めません。', { wire }))
  }

  private advance(length: number): void {
    if (length > this.bytes.length - this.offset) throw new Error(t('protobufの固定長データが途中で切れています。'))
    this.offset += length
  }
}

function requireWire(actual: number, expected: number, label: string): void {
  if (actual !== expected) throw new Error(t('{label}のprotobuf種類が壊れています。', { label }))
}

function asNumber(value: bigint, label: string): number {
  if (value > BigInt(Number.MAX_SAFE_INTEGER)) throw new Error(t('{label}が大きすぎます。', { label }))
  return Number(value)
}

function cleanText(bytes: Uint8Array, label: string, required: boolean): string {
  let value: string
  try { value = new TextDecoder('utf-8', { fatal: true }).decode(bytes).normalize('NFC').trim() }
  catch { throw new Error(t('{label}が正しいUTF-8ではありません。', { label })) }
  if ([...value].length > MAX_TEXT_LENGTH) throw new Error(t('{label}は{MAX_TEXT_LENGTH}文字以下にしてください。', { label, MAX_TEXT_LENGTH }))
  if ([...value].some(character => { const code = character.codePointAt(0)!; return code <= 0x1f || code === 0x7f })) {
    throw new Error(t('{label}に制御文字が入っています。', { label }))
  }
  if (required && !value) throw new Error(t('{label}が空です。', { label }))
  return value
}

function decodeBase64(value: string): Uint8Array {
  const normalized = value.replace(/ /gu, '+')
  if (!normalized || normalized.length > Math.ceil(MAX_PAYLOAD_BYTES / 3) * 4 + 4
    || !/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/u.test(normalized)) {
    throw new Error(t('移行データのbase64が壊れています。'))
  }
  let binary: string
  try { binary = atob(normalized) } catch { throw new Error(t('移行データのbase64を読めません。')) }
  if (binary.length > MAX_PAYLOAD_BYTES) throw new Error(t('移行データが1MBを超えています。'))
  return Uint8Array.from(binary, character => character.charCodeAt(0))
}

function otpUri(secret: Uint8Array, issuer: string, account: string, algorithm: TotpAlgorithm, digits: TotpDigits,
  type: GoogleAuthenticatorOtpType, counter: bigint): string {
  const label = issuer ? `${issuer}:${account}` : account
  const params = new URLSearchParams()
  params.set('secret', base32Encode(secret))
  if (issuer) params.set('issuer', issuer)
  params.set('algorithm', algorithm)
  params.set('digits', String(digits))
  if (type === 'hotp') params.set('counter', counter.toString())
  else params.set('period', '30')
  return `otpauth://${type}/${encodeURIComponent(label)}?${params.toString()}`
}

function parseOtpParameters(bytes: Uint8Array, batchId: string, batchIndex: number, position: number): GoogleAuthenticatorAccount {
  const reader = new ProtobufReader(bytes)
  let secret: Uint8Array | undefined
  let accountBytes: Uint8Array | undefined
  let issuerBytes: Uint8Array = new Uint8Array()
  let algorithmValue: bigint | undefined
  let digitsValue: bigint | undefined
  let typeValue: bigint | undefined
  let counter = 0n
  while (!reader.done) {
    const { field, wire } = reader.readTag()
    if (field === 1) { requireWire(wire, 2, t('秘密鍵')); secret = reader.readBytes() }
    else if (field === 2) { requireWire(wire, 2, t('アカウント名')); accountBytes = reader.readBytes() }
    else if (field === 3) { requireWire(wire, 2, t('発行元')); issuerBytes = reader.readBytes() }
    else if (field === 4) { requireWire(wire, 0, t('アルゴリズム')); algorithmValue = reader.readVarint() }
    else if (field === 5) { requireWire(wire, 0, t('桁数')); digitsValue = reader.readVarint() }
    else if (field === 6) { requireWire(wire, 0, t('ワンタイムの種類')); typeValue = reader.readVarint() }
    else if (field === 7) { requireWire(wire, 0, t('HOTPカウンター')); counter = reader.readVarint() }
    else reader.skip(wire, field)
  }
  if (!secret || secret.length < TOTP_LIMITS.minSecretBytes || secret.length > TOTP_LIMITS.maxSecretBytes) {
    throw new Error(t('秘密鍵の長さは{minSecretBytes}〜{maxSecretBytes}バイトにしてください。', { minSecretBytes: TOTP_LIMITS.minSecretBytes, maxSecretBytes: TOTP_LIMITS.maxSecretBytes }))
  }
  if (!accountBytes) throw new Error(t('アカウント名がありません。'))
  const account = cleanText(accountBytes, t('アカウント名'), true)
  const issuer = cleanText(issuerBytes, t('発行元'), false)
  const algorithm = algorithmValue === 1n ? 'SHA1' : algorithmValue === 2n ? 'SHA256' : algorithmValue === 3n ? 'SHA512' : null
  if (!algorithm) throw new Error(t('アルゴリズムの種類はSHA1、SHA256、SHA512のいずれかにしてください。'))
  const digits = digitsValue === 1n ? 6 : digitsValue === 2n ? 8 : null
  if (!digits) throw new Error(t('桁数の種類は6桁または8桁にしてください。'))
  const type = typeValue === 1n ? 'hotp' : typeValue === 2n ? 'totp' : null
  if (!type) throw new Error(t('ワンタイムの種類はTOTPまたはHOTPにしてください。'))
  return {
    id: `${batchId}:${batchIndex}:${position}`,
    issuer, account, algorithm, digits, type, batchIndex, position,
    uri: otpUri(secret, issuer, account, algorithm, digits, type, counter),
  }
}

/** Reads the fields used by Google Authenticator's MigrationPayload and skips unknown protobuf fields. */
export function readGoogleAuthenticatorMigrationUri(input: string): GoogleAuthenticatorMigrationPayload {
  let url: URL
  try { url = new URL(input.trim()) } catch { throw new Error(t('Google Authenticatorの移行文字列ではありません。')) }
  if (url.protocol !== 'otpauth-migration:' || url.hostname !== 'offline') throw new Error(t('otpauth-migration://offline の文字列を選んでください。'))
  const dataValues = url.searchParams.getAll('data')
  if (dataValues.length !== 1) throw new Error(t('移行文字列のdataは1つだけ必要です。'))
  const reader = new ProtobufReader(decodeBase64(dataValues[0]!))
  const parameterBytes: Uint8Array[] = []
  let version: bigint | undefined
  let batchSizeValue: bigint | undefined
  let batchIndexValue = 0n
  let batchIdValue: bigint | undefined
  while (!reader.done) {
    const { field, wire } = reader.readTag()
    if (field === 1) {
      requireWire(wire, 2, 'otp_parameters')
      if (parameterBytes.length >= MAX_ACCOUNTS) throw new Error(t('一度に取り込めるアカウントの件数は{count}件までです。', { count: MAX_ACCOUNTS.toLocaleString(getFormatLocale()) }))
      parameterBytes.push(reader.readBytes())
    }
    else if (field === 2) { requireWire(wire, 0, 'version'); version = reader.readVarint() }
    else if (field === 3) { requireWire(wire, 0, 'batch_size'); batchSizeValue = reader.readVarint() }
    else if (field === 4) { requireWire(wire, 0, 'batch_index'); batchIndexValue = reader.readVarint() }
    else if (field === 5) { requireWire(wire, 0, 'batch_id'); batchIdValue = reader.readVarint() }
    else reader.skip(wire, field)
  }
  if (version !== 1n) throw new Error(t('対応していないGoogle Authenticator移行データの版です。'))
  if (batchSizeValue === undefined || batchIdValue === undefined) throw new Error(t('分割QRの情報が足りません。'))
  const batchSize = asNumber(batchSizeValue, t('分割QRの枚数'))
  const batchIndex = asNumber(batchIndexValue, t('分割QRの番号'))
  if (batchSize < 1 || batchSize > MAX_BATCH_SIZE || batchIndex < 0 || batchIndex >= batchSize) throw new Error(t('分割QRの枚数または番号が壊れています。'))
  if (parameterBytes.length === 0) throw new Error(t('取り込めるワンタイムの種がありません。'))
  const batchId = batchIdValue.toString()
  return {
    version: 1, batchId, batchSize, batchIndex,
    accounts: parameterBytes.map((bytes, position) => parseOtpParameters(bytes, batchId, batchIndex, position)),
  }
}

export function appendGoogleAuthenticatorMigration(current: GoogleAuthenticatorMigrationSession | null, input: string): GoogleAuthenticatorMigrationSession {
  const next = readGoogleAuthenticatorMigrationUri(input)
  if (current && (current.batchId !== next.batchId || current.batchSize !== next.batchSize)) throw new Error(t('別の書き出しに属するQRです。今の読み取りを取り消してから始めてください。'))
  if (current?.readIndexes.includes(next.batchIndex)) throw new Error(t('この分割QRはすでに読み取りました。'))
  const readIndexes = [...(current?.readIndexes ?? []), next.batchIndex].sort((left, right) => left - right)
  const accounts = [...(current?.accounts ?? []), ...next.accounts]
    .sort((left, right) => left.batchIndex - right.batchIndex || left.position - right.position)
  if (accounts.length > MAX_ACCOUNTS) throw new Error(t('一度に取り込めるアカウントの件数は{count}件までです。', { count: MAX_ACCOUNTS.toLocaleString(getFormatLocale()) }))
  return { batchId: next.batchId, batchSize: next.batchSize, scanned: readIndexes.length,
    remaining: next.batchSize - readIndexes.length, readIndexes, accounts }
}

function comparable(value: string): string {
  return value.normalize('NFC').trim().toLocaleLowerCase('ja')
}

function otpIdentity(value: string): { issuer: string; account: string } | null {
  try {
    const url = new URL(value)
    if (url.protocol !== 'otpauth:' || !['totp', 'hotp'].includes(url.hostname.toLowerCase())) return null
    const label = decodeURIComponent(url.pathname.replace(/^\/+/, ''))
    const separator = label.indexOf(':')
    return {
      issuer: url.searchParams.get('issuer')?.trim() ?? (separator >= 0 ? label.slice(0, separator).trim() : ''),
      account: (separator >= 0 ? label.slice(separator + 1) : label).trim(),
    }
  } catch { return null }
}

function matchingEntry(account: GoogleAuthenticatorAccount, existing: readonly VaultEntry[], canWriteShared: boolean): VaultEntry | undefined {
  const issuer = comparable(account.issuer)
  const name = comparable(account.account)
  return existing.find(entry => {
    if (entry.kind !== 'login' || entry.archived || (entry.space === 'shared' && !canWriteShared)) return false
    const visibleIdentityMatches = Boolean(issuer) && comparable(entry.title) === issuer && comparable(entryField(entry, 'username')) === name
    const otpMatches = entry.fields.some(field => {
      if (field.purpose !== 'otp-secret') return false
      const identity = otpIdentity(field.value)
      return identity !== null && comparable(identity.issuer) === issuer && comparable(identity.account) === name
    })
    return visibleIdentityMatches || otpMatches
  })
}

export function planGoogleAuthenticatorImport(accounts: readonly GoogleAuthenticatorAccount[], existing: readonly VaultEntry[], canWriteShared = false): GoogleAuthenticatorImportChoice[] {
  return accounts.map(account => {
    const target = matchingEntry(account, existing, canWriteShared)
    const alreadyPresent = target?.fields.some(field => field.purpose === 'otp-secret' && field.value === account.uri) ?? false
    const replacesExistingOtp = !alreadyPresent && (target?.fields.some(field => field.purpose === 'otp-secret') ?? false)
    return { ...account, included: !alreadyPresent, targetMode: target ? 'existing' : 'new', targetEntryId: target?.id, targetTitle: target?.title,
      alreadyPresent, replacesExistingOtp, space: target?.space ?? 'personal' }
  })
}

export function mergeGoogleAuthenticatorImportChoices(planned: readonly GoogleAuthenticatorImportChoice[],
  previous: readonly GoogleAuthenticatorImportChoice[]): GoogleAuthenticatorImportChoice[] {
  const previousById = new Map(previous.map(choice => [choice.id, choice]))
  return planned.map(choice => {
    const kept = previousById.get(choice.id)
    return kept ? { ...choice, included: kept.included, space: kept.space, targetMode: kept.targetMode } : choice
  })
}

export function countGoogleAuthenticatorImportTargets(choices: readonly GoogleAuthenticatorImportChoice[]): { existing: number; created: number } {
  const selected = choices.filter(choice => choice.included && !choice.alreadyPresent)
  const existing = selected.filter(choice => choice.targetMode === 'existing' && choice.targetEntryId).length
  return { existing, created: selected.length - existing }
}

export function applyGoogleAuthenticatorImportChoices(existing: readonly VaultEntry[], choices: readonly GoogleAuthenticatorImportChoice[]): VaultEntry[] {
  const next = [...existing]
  for (const choice of choices) {
    if (!choice.included || choice.alreadyPresent) continue
    const label = choice.type === 'hotp' ? /* i18n-data */ 'ワンタイムコード (HOTP)' : /* i18n-data */ 'ワンタイムコード (TOTP)'
    const field = { id: crypto.randomUUID(), label, purpose: 'otp-secret' as const, value: choice.uri, sensitive: true, autofill: true }
    const targetIndex = choice.targetMode === 'existing' && choice.targetEntryId
      ? next.findIndex(entry => entry.id === choice.targetEntryId) : -1
    if (targetIndex >= 0) {
      const target = next[targetIndex]!
      if (!target.fields.some(existingField => existingField.purpose === 'otp-secret' && existingField.value === choice.uri)) {
        let replaced = false
        const fields = target.fields.flatMap(existingField => {
          if (existingField.purpose !== 'otp-secret') return [existingField]
          if (replaced) return []
          replaced = true
          return [{ ...field, id: existingField.id }]
        })
        next[targetIndex] = { ...target, fields: replaced ? fields : [...fields, field], updatedAt: new Date().toISOString() }
      }
      continue
    }
    next.push(draftToEntry({
      id: crypto.randomUUID(), parentId: null, kind: 'login', title: choice.issuer || choice.account, url: String(), username: choice.account,
      password: String(), totp: choice.uri, description: String(), environment: 'other', ownerLabel: String(),
      tags: t('Google Authenticator取込'), favorite: false, space: choice.space,
    }))
  }
  return next
}
