import { sha256Hex, utf8 } from '../../core/encoding'
import { base32Encode, normalizeTotpInput } from '../../core/totp'
import { parseCsv } from './csv'
import type { AutoTypeRule, UrlRule } from '../../core/types'
import type { CredentialField, EntryAttachment, SpaceKind, VaultEntry } from '../vault/types'
import { ATTACHMENT_MAX_FILE_BYTES, ATTACHMENT_MAX_SPACE_BYTES, type AttachmentBlob } from '../vault/attachments'
import { entryField } from '../vault/types'
import { isItemKind, isItemPurpose } from '../vault/itemKinds'
import { normalizeSignInWith, signInAccountDisplay } from '../vault/signInWith'
import { rewriteFieldReferenceIds } from '../vault/fieldReferences'
import { localDayOfInstant } from '../vault/entryExpiry'
import { nearestEntryColor } from '../vault/entryColor'
import { en } from '../../i18n/en'
import { getFormatLocale, t, tKey } from '../../i18n/translate'

/**
 * On-device import of KeePass 2.x XML (`File > Export > KeePass XML (2.x)`) and KeePass 1.x CSV.
 * File contents never leave this module for sync, the broker, AI or logs.
 * Node's test environment has no DOMParser, so a small XML parser covering only what KeePass XML needs is
 * built in.
 */

export const KEEPASS_LIMITS = Object.freeze({ maxBytes: 20 * 1024 * 1024, maxEntries: 20_000, maxDepth: 32 })

// ---------------------------------------------------------------- mini XML

export interface XmlNode { name: string; attrs: Record<string, string>; children: XmlNode[]; text: string }

const ENTITY: Record<string, string> = { lt: '<', gt: '>', amp: '&', quot: '"', apos: "'" }

function decodeEntities(value: string): string {
  return value.replace(/&(#x[0-9a-fA-F]+|#\d+|[a-zA-Z]+);/g, (whole, body: string) => {
    if (body[0] === '#') {
      const code = body[1] === 'x' || body[1] === 'X' ? Number.parseInt(body.slice(2), 16) : Number.parseInt(body.slice(1), 10)
      return code <= 0x10ffff ? String.fromCodePoint(code) : whole
    }
    return ENTITY[body] ?? whole
  })
}

/** Parses well-formed XML into a tree. DOCTYPE/entity declarations are rejected (XXE protection). */
export function parseXml(text: string): XmlNode {
  const source = text.replace(/^\ufeff/, '')
  if (/<!DOCTYPE/i.test(source)) throw new Error(t('DOCTYPE を含む XML は取り込めません。'))
  const root: XmlNode = { name: '#document', attrs: {}, children: [], text: '' }
  const stack: XmlNode[] = [root]
  let index = 0
  const length = source.length
  while (index < length) {
    const open = source.indexOf('<', index)
    if (open < 0) { stack[stack.length - 1].text += decodeEntities(source.slice(index)); break }
    if (open > index) stack[stack.length - 1].text += decodeEntities(source.slice(index, open))
    if (source.startsWith('<!--', open)) {
      const end = source.indexOf('-->', open + 4); if (end < 0) throw new Error(t('コメントが閉じられていません。'))
      index = end + 3; continue
    }
    if (source.startsWith('<![CDATA[', open)) {
      const end = source.indexOf(']]>', open + 9); if (end < 0) throw new Error(t('CDATA が閉じられていません。'))
      stack[stack.length - 1].text += source.slice(open + 9, end); index = end + 3; continue
    }
    if (source.startsWith('<?', open)) {
      const end = source.indexOf('?>', open + 2); if (end < 0) throw new Error(t('XML 宣言が閉じられていません。'))
      index = end + 2; continue
    }
    const close = findTagEnd(source, open)
    if (close < 0) throw new Error(t('タグが閉じられていません。'))
    const body = source.slice(open + 1, close)
    if (body[0] === '/') {
      const name = body.slice(1).trim()
      const current = stack.pop()
      if (!current || current.name !== name) throw new Error(t('タグの対応が取れません: </{name}>', { name }))
      index = close + 1; continue
    }
    const selfClosing = body.endsWith('/')
    const inner = selfClosing ? body.slice(0, -1) : body
    const nameMatch = /^([^\s/>]+)/.exec(inner)
    if (!nameMatch) throw new Error(t('タグ名を読めません。'))
    const node: XmlNode = { name: nameMatch[1], attrs: parseAttrs(inner.slice(nameMatch[1].length)), children: [], text: '' }
    stack[stack.length - 1].children.push(node)
    if (!selfClosing) {
      stack.push(node)
      if (stack.length > KEEPASS_LIMITS.maxDepth + 8) throw new Error(t('XML の入れ子が深すぎます。'))
    }
    index = close + 1
  }
  if (stack.length !== 1) throw new Error(t('タグが閉じられていません: <{name}>', { name: stack[stack.length - 1].name }))
  return root
}

function findTagEnd(source: string, open: number): number {
  let quote = ''
  for (let index = open + 1; index < source.length; index += 1) {
    const character = source[index]
    if (quote) { if (character === quote) quote = '' }
    else if (character === '"' || character === "'") quote = character
    else if (character === '>') return index
  }
  return -1
}

function parseAttrs(text: string): Record<string, string> {
  const attrs: Record<string, string> = {}
  const pattern = /([^\s=]+)\s*=\s*(?:"([^"]*)"|'([^']*)')/g
  let match: RegExpExecArray | null
  while ((match = pattern.exec(text)) !== null) attrs[match[1]] = decodeEntities(match[2] ?? match[3] ?? '')
  return attrs
}

const child = (node: XmlNode, name: string): XmlNode | undefined => node.children.find((item) => item.name === name)
const children = (node: XmlNode, name: string): XmlNode[] => node.children.filter((item) => item.name === name)
const textOf = (node: XmlNode | undefined, name: string): string => (node && child(node, name)?.text) ?? ''

// ---------------------------------------------------------------- model

export interface KeePassCustomField { key: string; value: string; protected: boolean }

export const KEY_VAULT_KDBX_METADATA_FIELD = 'Key Vault export metadata'
export const KEY_VAULT_KDBX_METADATA_SOURCE = 'com.ryuko.keyvault/export'
export const KEY_VAULT_KDBX_METADATA_MAX_CHARS = 1_000_000
export const KEY_VAULT_KDBX_METADATA_MAX_FIELDS = 20_000
export const KEY_VAULT_KDBX_SIGNIN_WITH_FIELD = 'KV_SIGNIN_WITH'
/**
 * The item re-prompt mark. KeePassXC has no such setting, so Key Vault keeps it in the entry CustomData
 * (KDBX 4) under its own key with the value `true`; any other value or a missing key means not marked.
 */
export const KEY_VAULT_KDBX_REPROMPT_ITEM = 'KeyVault.Reprompt'
export const KEY_VAULT_KDBX_SIGNIN_ACCOUNT_FIELD = 'KV_SIGNIN_ACCOUNT'
export const KEEPASSXC_BROWSER_HIDE_ENTRY = 'BrowserHideEntry'
export const KEEPASSXC_BROWSER_SKIP_AUTO_SUBMIT = 'BrowserSkipAutoSubmit'
export const KPEX_PASSKEY_FIELDS = Object.freeze({
  'passkey-username': 'KPEX_PASSKEY_USERNAME',
  'passkey-rp-id': 'KPEX_PASSKEY_RELYING_PARTY',
  'passkey-credential-id': 'KPEX_PASSKEY_CREDENTIAL_ID',
  'passkey-user-handle': 'KPEX_PASSKEY_USER_HANDLE',
  'passkey-private-key': 'KPEX_PASSKEY_PRIVATE_KEY_PEM',
} as const)

export interface KeyVaultKdbxMetadata {
  source: typeof KEY_VAULT_KDBX_METADATA_SOURCE
  version: 1
  kind: Exclude<VaultEntry['kind'], 'group' | 'login'>
  environment: VaultEntry['environment']
  ownerLabel: string
  favorite: boolean
  fields: Array<{ key: string; label?: string; purpose: CredentialField['purpose']; sensitive: boolean; autofill: boolean }>
}

const KEY_VAULT_ENVIRONMENTS = new Set(['local', 'lan', 'cloud', 'customer', 'other'])

/** Login field purposes; every other purpose a file may name comes from the item kinds themselves. */
const LOGIN_FIELD_PURPOSES = new Set(['username', 'password', 'email', 'account-id', 'tenant', 'otp-secret', 'text', 'secret'])

/** OS registration is device-local and must never be restored from a portable export. */
const isPortablePurpose = (purpose: string): boolean =>
  LOGIN_FIELD_PURPOSES.has(purpose) || (isItemPurpose(purpose as CredentialField['purpose']) && purpose !== 'env-registration')

function isKeePassPasskey(entry: KeePassEntry): boolean {
  const keys = new Set(entry.custom.map((field) => field.key))
  return Object.values(KPEX_PASSKEY_FIELDS).every((key) => keys.has(key))
}

export function keyVaultKdbxMetadata(entry: KeePassEntry): KeyVaultKdbxMetadata | null {
  const marker = entry.custom.find((field) => field.key === KEY_VAULT_KDBX_METADATA_FIELD && field.protected)
  if (!marker || marker.value.length > KEY_VAULT_KDBX_METADATA_MAX_CHARS) return null
  let value: unknown
  try { value = JSON.parse(marker.value) } catch { return null }
  if (!value || typeof value !== 'object') return null
  const candidate = value as Partial<KeyVaultKdbxMetadata>
  if (candidate.source !== KEY_VAULT_KDBX_METADATA_SOURCE || candidate.version !== 1 || !isItemKind(String(candidate.kind) as VaultEntry['kind'])
    || !KEY_VAULT_ENVIRONMENTS.has(String(candidate.environment)) || typeof candidate.ownerLabel !== 'string'
    || typeof candidate.favorite !== 'boolean' || !Array.isArray(candidate.fields) || candidate.fields.length > KEY_VAULT_KDBX_METADATA_MAX_FIELDS) return null
  const fields: KeyVaultKdbxMetadata['fields'] = []
  const used = new Set<string>()
  for (const raw of candidate.fields as unknown[]) {
    if (!raw || typeof raw !== 'object') return null
    const field = raw as Partial<KeyVaultKdbxMetadata['fields'][number]>
    if (typeof field.key !== 'string' || !field.key || used.has(field.key)
      || (field.label !== undefined && (typeof field.label !== 'string' || field.label.length > KEY_VAULT_KDBX_METADATA_MAX_CHARS)) || !isPortablePurpose(String(field.purpose))
      || typeof field.sensitive !== 'boolean' || typeof field.autofill !== 'boolean') return null
    used.add(field.key)
    fields.push(field as KeyVaultKdbxMetadata['fields'][number])
  }
  return { ...candidate, fields } as KeyVaultKdbxMetadata
}

/** The kind an entry becomes in the vault. */
export function keePassItemKind(entry: KeePassEntry): Exclude<VaultEntry['kind'], 'group'> {
  return keyVaultKdbxMetadata(entry)?.kind ?? (isKeePassPasskey(entry) ? 'passkey' : 'login')
}

/** The English text of a dictionary key, whatever language is on: a file may have been written in either one. */
export const englishText = (text: string): string => Object.hasOwn(en, text) ? (en as Readonly<Record<string, string>>)[text]! : text

/** The values KeePass has a standard place for, and the others, which become custom strings. */
export function portableFields(entry: VaultEntry) {
  const first = (...purposes: CredentialField['purpose'][]) => entry.kind === 'login' ? entry.fields.find((item) => purposes.includes(item.purpose)) : undefined
  const username = first('username', 'account-id', 'email')
  const password = first('password', 'secret')
  const totp = first('otp-secret')
  const extra = entry.fields.filter((item) => item !== username && item !== password && item !== totp
    && item.purpose !== 'env-registration' && item.value.length > 0)
  return { username, password, totp, extra }
}

const RESERVED_FIELD_NAMES = ['Title', 'UserName', 'Password', 'URL', 'Notes', 'otp', 'TimeOtp-Secret-Base32', 'TimeOtp-Algorithm',
  'TimeOtp-Length', 'TimeOtp-Period', KEY_VAULT_KDBX_SIGNIN_WITH_FIELD, KEY_VAULT_KDBX_SIGNIN_ACCOUNT_FIELD]

/** The KDBX string name of each extra field. The names depend on the item and the language only, so a sync can find the field again. */
export function keePassFieldNames(entry: VaultEntry, translate: (text: string) => string = t): Map<CredentialField, string> {
  const used = new Set(RESERVED_FIELD_NAMES.map((name) => name.toLocaleLowerCase('en-US')))
  if (entry.kind !== 'login') used.add(KEY_VAULT_KDBX_METADATA_FIELD.toLocaleLowerCase('en-US'))
  const names = new Map<CredentialField, string>()
  for (const item of portableFields(entry).extra) {
    const passkeyName = entry.kind === 'passkey' ? KPEX_PASSKEY_FIELDS[item.purpose as keyof typeof KPEX_PASSKEY_FIELDS] : undefined
    const base = passkeyName ?? translate(item.label.trim() || tKey('追加項目'))
    let name = base, suffix = 2
    while (used.has(name.toLocaleLowerCase('en-US')) || /^KP2A_URL(?:_\d+)?$/i.test(name)) name = `${base} (${suffix++})`
    used.add(name.toLocaleLowerCase('en-US'))
    names.set(item, name)
  }
  return names
}

/** URLs of an item besides its main one (written as KP2A_URL strings). */
export function portableExtraUrls(entry: VaultEntry): string[] {
  return [...new Set((entry.urlRules ?? []).map((rule) => rule.url.trim()).filter((url) => url && url !== entry.url.trim()))]
}

/**
 * The window rules a KDBX entry can hold. KeePass has one Enabled flag per entry, so mixed rules
 * export only the enabled ones.
 */
export function portableAutoTypeRules(entry: VaultEntry): { enabled: boolean; rules: AutoTypeRule[] } {
  const rules = entry.autoTypeRules?.filter((rule) => rule.windowTitle) ?? []
  const enabled = rules.some((rule) => rule.enabled)
  return { enabled, rules: enabled ? rules.filter((rule) => rule.enabled) : rules }
}

export interface KeePassEntry {
  /** Key that is unique within the import source (UUID or sequence number). */
  uuid: string
  /** Group names, excluding the root. */
  groupPath: string[]
  title: string
  username: string
  password: string
  url: string
  /** Additional URLs, such as `KP2A_URL_*`. */
  extraUrls: string[]
  notes: string
  /** Normalized `otpauth://totp/...`, or '' if there is none. */
  otp: string
  /** Why a TOTP field that was present could not be normalized. */
  otpError?: string
  custom: KeePassCustomField[]
  /** KDBX only: KeePassXC browser custom data. XML and CSV leave this absent. */
  browserFill?: VaultEntry['browserFill']
  /** KeePass AutoType/Association pairs. KDBX keeps these separately from URL matching. */
  autoTypeAssociations?: Array<{ window: string; sequence: string; enabled: boolean }>
  tags: string[]
  /** KeePass BackgroundColor as written (`#RRGGBB`); mapped to the nearest palette color on import. */
  backgroundColor?: string
  /** The Key Vault re-prompt mark read from the entry CustomData (KEY_VAULT_KDBX_REPROMPT_ITEM). */
  reprompt?: boolean
  created?: string
  modified?: string
  expires?: string
  historyCount: number
  /** Names of every attached file (XML and CSV carry names only). */
  attachments: string[]
  /**
   * KDBX only: each attached file read from the database, in `attachments` order. `prepared` is absent
   * when the file is over the per-file limit (its bytes are not kept).
   */
  attachmentFiles?: KeePassAttachmentFile[]
  /** KDBX only: the entry's custom icon (Meta/CustomIcons), already checked and named by its SHA-256. */
  customIcon?: { id: string; blob: AttachmentBlob; size: number }
  inRecycleBin: boolean
}

export interface KeePassAttachmentFile {
  name: string
  size: number
  prepared?: { attachment: EntryAttachment; blob: AttachmentBlob }
}

export interface KeePassGroup { path: string[]; inRecycleBin: boolean }

export interface KeePassDocument {
  format: 'xml' | 'csv' | 'kdbx'
  databaseName: string
  /** Selected basename only; never retain a local filesystem path. */
  sourceName?: string
  /** Meta DefaultUserName (KeePass Database Settings); filled into an empty space default only. */
  defaultUserName?: string
  /** Meta DatabaseDescription; filled into an empty space description only. */
  description?: string
  /** KDBX only: entry/group UUIDs recorded in DeletedObjects. */
  deletedObjectUuids?: string[]
  groups: KeePassGroup[]
  entries: KeePassEntry[]
  /** Meta/HistoryMaxItems: a count, `null` for KeePass's -1 (unlimited), absent when the file has none. */
  historyMaxItems?: number | null
}

/** Read KeePass HistoryMaxItems; -1 (or any negative) is unlimited, anything unreadable is absent. */
export function keePassHistoryMaxItems(value: number | string | undefined): number | null | undefined {
  const number = typeof value === 'string' ? (/^-?\d+$/u.test(value.trim()) ? Number(value.trim()) : Number.NaN) : value
  if (number === undefined || !Number.isSafeInteger(number)) return undefined
  return number < 0 ? null : number
}

/** Preview text for the import summary; the vault's own limit is left as it is (lowering it would drop history). */
export function keePassHistoryLimitNote(document: KeePassDocument): string {
  if (document.historyMaxItems === undefined) return ''
  const limit = document.historyMaxItems === null ? t('無制限') : t('{limit}件', { limit: document.historyMaxItems })
  return t(' / KeePass の履歴の上限 {limit}（この金庫の設定は変えません）', { limit })
}

function isoDate(value: string): string | undefined {
  const trimmed = value.trim()
  if (!trimmed) return undefined
  // KeePass 2.35+ writes a binary .NET DateTime (ticks) as Base64: seconds since 0001-01-01 (int64 LE).
  if (!/^\d{4}-\d{2}-\d{2}/.test(trimmed) && /^[A-Za-z0-9+/=]+$/.test(trimmed)) {
    try {
      const bytes = Uint8Array.from(atob(trimmed), (character) => character.charCodeAt(0))
      if (bytes.length === 8) {
        let seconds = 0n
        for (let index = 7; index >= 0; index -= 1) seconds = (seconds << 8n) | BigInt(bytes[index])
        const epochOffset = 62135596800n // Seconds from 0001-01-01 to 1970-01-01
        const date = new Date(Number(seconds - epochOffset) * 1000)
        if (!Number.isNaN(date.getTime())) return date.toISOString()
      }
    } catch { /* fall through */ }
  }
  const date = new Date(trimmed)
  return Number.isNaN(date.getTime()) ? undefined : date.toISOString()
}

export function normalizeKeePassOtp(fields: KeePassCustomField[], title: string, username: string): { otp: string; error?: string; consumed: Set<string> } {
  const consumed = new Set<string>()
  const byKey = new Map(fields.map((field) => [field.key, field.value]))
  const timeOtpKeys = ['TimeOtp-Secret', 'TimeOtp-Secret-Base32', 'TimeOtp-Secret-Hex', 'TimeOtp-Secret-Base64', 'TimeOtp-Length', 'TimeOtp-Period', 'TimeOtp-Algorithm']
  // 1) KeePass 2.47+ standard: `otp` = otpauth:// URI
  const otpField = fields.find((field) => field.key.toLowerCase() === 'otp')
  let candidate = ''
  let settings: { algorithm?: string; digits?: string; period?: string } = {}
  if (otpField && /^otpauth:/i.test(otpField.value.trim())) {
    candidate = otpField.value.trim()
    consumed.add(otpField.key)
    for (const key of timeOtpKeys) if (byKey.has(key)) consumed.add(key)
  }
  else {
    // 2) KeePass built-in `TimeOtp-Secret` / `TimeOtp-Secret-Base32` / `-Hex` / `-Base64`, `TimeOtp-Length`
    // / `-Period` / `-Algorithm`
    const base32 = byKey.get('TimeOtp-Secret-Base32') ?? ''
    const plain = byKey.get('TimeOtp-Secret') ?? ''
    const hex = byKey.get('TimeOtp-Secret-Hex') ?? ''
    const base64 = byKey.get('TimeOtp-Secret-Base64') ?? ''
    let secret = base32.trim()
    if (!secret && plain) secret = base32Encode(utf8(plain))
    if (!secret && hex) secret = base32Encode(Uint8Array.from(hex.replace(/\s/g, '').match(/.{1,2}/g) ?? [], (pair) => Number.parseInt(pair, 16)))
    if (!secret && base64) { try { secret = base32Encode(Uint8Array.from(atob(base64.trim()), (character) => character.charCodeAt(0))) } catch { secret = '' } }
    if (!secret && otpField) { candidate = otpField.value.trim(); consumed.add(otpField.key) }
    else if (secret) {
      for (const key of timeOtpKeys) if (byKey.has(key)) consumed.add(key)
      settings = { algorithm: byKey.get('TimeOtp-Algorithm'), digits: byKey.get('TimeOtp-Length'), period: byKey.get('TimeOtp-Period') }
      const params = new URLSearchParams({ secret })
      if (settings.algorithm) params.set('algorithm', settings.algorithm.replace(/^HMAC-?/i, '').replace('-', ''))
      if (settings.digits) params.set('digits', settings.digits)
      if (settings.period) params.set('period', settings.period)
      if (settings.digits?.trim() === '5') params.set('encoder', 'steam')
      candidate = `otpauth://totp/${encodeURIComponent(title ? `${title}:${username}` : username)}?${params.toString()}`
    }
  }
  if (!candidate) return { otp: '', consumed }
  try { return { otp: normalizeTotpInput(candidate, { issuer: title, account: username }), consumed } }
  catch (reason) { consumed.clear(); return { otp: '', error: reason instanceof Error ? reason.message : t('TOTP を解釈できません'), consumed } }
}

const STANDARD_KEYS = new Set(['Title', 'UserName', 'Password', 'URL', 'Notes'])

/** The entry's own CustomData only; History and group CustomData are other nodes. */
function xmlRepromptMark(node: XmlNode): boolean {
  const customData = child(node, 'CustomData')
  return customData ? children(customData, 'Item').some((item) => textOf(item, 'Key') === KEY_VAULT_KDBX_REPROMPT_ITEM && textOf(item, 'Value').trim() === 'true') : false
}

function readEntry(node: XmlNode, groupPath: string[], inRecycleBin: boolean, fallbackIndex: number): KeePassEntry {
  const strings = children(node, 'String').map((item) => {
    const valueNode = child(item, 'Value')
    return { key: textOf(item, 'Key'), value: valueNode?.text ?? '', protected: (valueNode?.attrs.ProtectInMemory ?? valueNode?.attrs.Protected ?? '').toLowerCase() === 'true' }
  })
  const get = (key: string) => strings.find((item) => item.key === key)?.value ?? ''
  const title = get('Title'), username = get('UserName')
  const others = strings.filter((item) => !STANDARD_KEYS.has(item.key))
  const otp = normalizeKeePassOtp(others, title, username)
  const extraUrls = others.filter((item) => /^KP2A_URL(_\d+)?$/i.test(item.key) && item.value.trim()).map((item) => item.value.trim())
  const custom = others.filter((item) => !otp.consumed.has(item.key) && !/^KP2A_URL(_\d+)?$/i.test(item.key))
  const times = child(node, 'Times')
  const expiresFlag = textOf(times, 'Expires').toLowerCase() === 'true'
  const history = child(node, 'History')
  const autoType = child(node, 'AutoType')
  const autoTypeEnabled = textOf(autoType, 'Enabled').toLowerCase() !== 'false'
  const autoTypeAssociations = autoType ? children(autoType, 'Association').flatMap((association) => {
    const window = textOf(association, 'Window')
    const sequence = textOf(association, 'KeystrokeSequence')
    return window && sequence ? [{ window, sequence, enabled: autoTypeEnabled }] : []
  }) : []
  return {
    uuid: textOf(node, 'UUID') || `entry-${fallbackIndex}`, groupPath, title, username, password: get('Password'), url: get('URL').trim(), extraUrls,
    notes: get('Notes'), otp: otp.otp, ...(otp.error ? { otpError: otp.error } : {}), custom,
    ...(autoTypeAssociations.length ? { autoTypeAssociations } : {}),
    tags: textOf(node, 'Tags').split(/[;,]/).map((tag) => tag.trim()).filter(Boolean),
    ...(textOf(node, 'BackgroundColor').trim() ? { backgroundColor: textOf(node, 'BackgroundColor').trim() } : {}),
    ...(xmlRepromptMark(node) ? { reprompt: true } : {}),
    created: isoDate(textOf(times, 'CreationTime')), modified: isoDate(textOf(times, 'LastModificationTime')),
    expires: expiresFlag ? isoDate(textOf(times, 'ExpiryTime')) : undefined,
    historyCount: history ? children(history, 'Entry').length : 0,
    attachments: children(node, 'Binary').map((item) => textOf(item, 'Key')).filter(Boolean),
    inRecycleBin,
  }
}

/** Reads KeePass 2.x XML into the group hierarchy and entries (history: count only; attachments: names
 * only). */
export function parseKeePassXml(text: string): KeePassDocument {
  if (utf8(text).length > KEEPASS_LIMITS.maxBytes) throw new Error(t('KeePass XML は20MB以下にしてください。'))
  const document = parseXml(text)
  const fileNode = child(document, 'KeePassFile')
  if (!fileNode) throw new Error(t('KeePass 2.x XML ではありません (KeePassFile 要素がありません)。'))
  const meta = child(fileNode, 'Meta')
  const recycleUuid = textOf(meta, 'RecycleBinUUID')
  const rootGroup = child(child(fileNode, 'Root') ?? fileNode, 'Group')
  if (!rootGroup) throw new Error(t('Root/Group 要素がありません。'))
  const groups: KeePassGroup[] = []
  const entries: KeePassEntry[] = []
  let counter = 0
  const walk = (group: XmlNode, path: string[], inRecycleBin: boolean, depth: number) => {
    if (depth > KEEPASS_LIMITS.maxDepth) throw new Error(t('グループの入れ子が深すぎます。'))
    for (const entryNode of children(group, 'Entry')) {
      counter += 1
      if (counter > KEEPASS_LIMITS.maxEntries) throw new Error(t('一度に取り込めるのは{count}件までです。', { count: KEEPASS_LIMITS.maxEntries.toLocaleString(getFormatLocale()) }))
      entries.push(readEntry(entryNode, path, inRecycleBin, counter))
    }
    for (const sub of children(group, 'Group')) {
      const name = textOf(sub, 'Name').trim() || t('名称未設定')
      const uuid = textOf(sub, 'UUID')
      const recycle = inRecycleBin || (recycleUuid !== '' && uuid === recycleUuid) || (!recycleUuid && /^(recycle ?bin|ごみ箱)$/i.test(name))
      const subPath = [...path, name]
      groups.push({ path: subPath, inRecycleBin: recycle })
      walk(sub, subPath, recycle, depth + 1)
    }
  }
  walk(rootGroup, [], false, 0)
  const historyMaxItems = keePassHistoryMaxItems(textOf(meta, 'HistoryMaxItems'))
  const defaultUserName = textOf(meta, 'DefaultUserName').trim()
  const description = textOf(meta, 'DatabaseDescription').trim()
  return { format: 'xml', databaseName: textOf(meta, 'DatabaseName') || textOf(rootGroup, 'Name'),
    ...(defaultUserName ? { defaultUserName } : {}), ...(description ? { description } : {}), groups, entries,
    ...(historyMaxItems !== undefined ? { historyMaxItems } : {}) }
}

// ---------------------------------------------------------------- CSV (1.x)

/** KeePass 1.x CSV: `"Account","Login Name","Password","Web Site","Comments"`. No group column, so all go
 * under the root. */
export function parseKeePassCsv(text: string): KeePassDocument {
  if (utf8(text).length > KEEPASS_LIMITS.maxBytes) throw new Error(t('KeePass CSV は20MB以下にしてください。'))
  const source = text.replace(/^\ufeff/, '')
  let firstRecord: string[] = []
  try {
    firstRecord = parseCsv(source, { firstRecordOnly: true })[0] ?? []
  } catch {
    // A valid KeePass 1.x record can use backslash escapes that are not valid RFC CSV.
    // The full legacy parse below will validate that dialect.
  }
  const columns = new Set(firstRecord.map(cell => cell.trim().toLowerCase()))
  const keepassXc = ['group', 'title', 'username', 'password', 'url', 'notes'].every(name => columns.has(name))
  const rows = parseCsv(source, { backslashQuote: !keepassXc })
  if (rows.length === 0) throw new Error(t('取り込めるエントリがありません。'))
  const norm = (value: string) => value.trim().toLowerCase().replace(/[ _-]/g, '')
  const header = rows[0].map(norm)
  const find = (...names: string[]) => header.findIndex((item) => names.includes(item))
  let indexes = { title: find('account', 'title'), user: find('loginname', 'username', 'user'), pass: find('password'), url: find('website', 'url'), notes: find('comments', 'notes'), group: find('group') }
  let body = rows.slice(1)
  if (indexes.title < 0 && indexes.pass < 0) {
    // No header (KeePass 1.x default): fixed column order
    indexes = { title: 0, user: 1, pass: 2, url: 3, notes: 4, group: -1 }; body = rows
  } else if (indexes.pass < 0 || indexes.user < 0) throw new Error(t('Account, Login Name, Password, Web Site, Comments 列を判別できません。KeePass 1.x の CSV を選んでください。'))
  if (body.length > KEEPASS_LIMITS.maxEntries) throw new Error(t('一度に取り込めるのは{count}件までです。', { count: KEEPASS_LIMITS.maxEntries.toLocaleString(getFormatLocale()) }))
  const cell = (row: string[], index: number) => (index >= 0 ? row[index] ?? '' : '')
  const otpColumn = keepassXc ? find('totp') : -1
  const dateColumns = keepassXc ? [
    { key: t('KeePassXC 作成日時'), index: find('created') },
    { key: t('KeePassXC 更新日時'), index: find('lastmodified') },
  ] : []
  const groups = new Map<string, KeePassGroup>()
  const entries = body.map((row, index) => {
    const groupPath = cell(row, indexes.group).split('/').map((item) => item.trim()).filter(Boolean)
    for (let depth = 1; depth <= groupPath.length; depth += 1) { const key = groupPath.slice(0, depth).join('\u0000'); if (!groups.has(key)) groups.set(key, { path: groupPath.slice(0, depth), inRecycleBin: false }) }
    const title = cell(row, indexes.title).trim()
    const username = cell(row, indexes.user).trim()
    const rawOtp = cell(row, otpColumn).trim()
    const otp = normalizeKeePassOtp(rawOtp ? [{ key: 'otp', value: rawOtp, protected: true }] : [], title, username)
    if (otp.error) throw new Error(t('{value}行目の確認コードを読み取れません。取り込みを中止しました。', { value: index + 2 }))
    const custom = dateColumns.filter(column => cell(row, column.index))
      .map(column => ({ key: column.key, value: cell(row, column.index), protected: false }))
    return {
      uuid: `csv-${index + 1}`, groupPath, title, username, password: cell(row, indexes.pass),
      url: cell(row, indexes.url).trim(), extraUrls: [], notes: cell(row, indexes.notes), otp: otp.otp, custom, tags: [], historyCount: 0, attachments: [], inRecycleBin: false,
    } satisfies KeePassEntry
  })
  return { format: 'csv', databaseName: '', groups: [...groups.values()], entries }
}

export function parseKeePassFile(fileName: string, text: string): KeePassDocument {
  if (/\.xml$/i.test(fileName) || /^\s*(<\?xml|<KeePassFile)/.test(text.replace(/^\ufeff/, ''))) return parseKeePassXml(text)
  return parseKeePassCsv(text)
}

// ---------------------------------------------------------------- plan / apply

export type ConflictChoice = 'overwrite' | 'keep-both' | 'skip'

export interface KeePassPlanRow {
  entry: KeePassEntry
  /** Full path for display, `group / subgroup / Title`. */
  fullPath: string
  /** Conflicts with an existing KagiHub entry (same full path + Title). */
  conflictWith?: VaultEntry
  /** Duplicated within the import source (several with the same full path + Title). */
  duplicateInSource: boolean
  /** Existing item has the same site, login ID, and password; importing adds provenance without a second item. */
  identical?: boolean
  excluded: boolean
  /** Files that will be attached to the imported item. */
  attachmentsTaken: EntryAttachment[]
  /** Names of files left out (no content in the source, over a limit, or no room in the space). */
  attachmentsLeft: string[]
  /** SHA-256 of the custom icon that will be set on the imported item (absent when none or no room). */
  customIconTaken?: string
}

export interface KeePassPlan {
  document: KeePassDocument
  rows: KeePassPlanRow[]
  groups: KeePassGroup[]
  stats: { groups: number; entries: number; totp: number; totpErrors: number; attachmentsImported: number; attachmentsSkipped: number; attachmentNames: string[]; duplicates: number; conflicts: number; recycleBinEntries: number; historyEntries: number; missingReferences: number }
}

export interface KeePassPlanOptions {
  includeRecycleBin?: boolean
  space: SpaceKind
  parentId?: string | null
  /** Bytes of file content the target space can still take (default: the whole space limit). */
  attachmentRoomBytes?: number
}

function sourceTag(sourceName: string | undefined): string[] {
  if (!sourceName) return []
  const safeName = sourceName.replace(/[\u0000-\u001f\u007f]/g, '').slice(0, 80)
  return safeName ? [t('取込元:{safeName}', { safeName })] : []
}

const pathKey = (parts: string[]) => parts.map((part) => part.trim().toLowerCase()).join('\u0000')

const entryPathKey = (entry: KeePassEntry) => pathKey([...entry.groupPath, entry.title || t('(無題)')])

/** Index from full path to entry, walking from `parentId` within the given space of the existing vault. */
function indexExisting(existing: VaultEntry[], space: SpaceKind, parentId: string | null): Map<string, VaultEntry[]> {
  const byParent = new Map<string | null, VaultEntry[]>()
  for (const entry of existing) { if (entry.space !== space) continue; const list = byParent.get(entry.parentId) ?? []; list.push(entry); byParent.set(entry.parentId, list) }
  const index = new Map<string, VaultEntry[]>()
  const walk = (id: string | null, path: string[]) => {
    for (const entry of byParent.get(id) ?? []) {
      const nextPath = [...path, entry.title]
      const key = `${entry.kind}:${pathKey(nextPath)}`
      index.set(key, [...(index.get(key) ?? []), entry])
      if (entry.kind === 'group') walk(entry.id, nextPath)
    }
  }
  walk(parentId, [])
  return index
}

function existingLoginsInScope(existing: VaultEntry[], space: SpaceKind, parentId: string | null): VaultEntry[] {
  const byParent = new Map<string | null, VaultEntry[]>()
  for (const entry of existing) {
    if (entry.space !== space) continue
    byParent.set(entry.parentId, [...(byParent.get(entry.parentId) ?? []), entry])
  }
  const logins: VaultEntry[] = []
  const walk = (parent: string | null) => {
    for (const entry of byParent.get(parent) ?? []) {
      if (entry.kind === 'login') logins.push(entry)
      else walk(entry.id)
    }
  }
  walk(parentId)
  return logins
}

const siteIdentity = (url: string) => {
  const trimmed = url.trim()
  if (!trimmed) return ''
  try { return new URL(trimmed).hostname.toLowerCase() }
  catch { return trimmed.toLowerCase() }
}
const importedUsername = (entry: VaultEntry) => entry.fields.find((field) => field.purpose === 'username')?.value ?? ''
const importedPassword = (entry: VaultEntry) => entry.fields.find((field) => field.purpose === 'password')?.value ?? ''
function hasSameSiteAndUsername(entry: KeePassEntry, candidate: VaultEntry): boolean {
  const site = siteIdentity(entry.url)
  return Boolean(site && entry.username && site === siteIdentity(candidate.url) && entry.username === importedUsername(candidate))
}
function hasSameCredentials(entry: KeePassEntry, candidate: VaultEntry): boolean {
  return hasSameSiteAndUsername(entry, candidate) && entry.password === importedPassword(candidate)
}

export function planKeePassImport(document: KeePassDocument, existing: VaultEntry[], options: KeePassPlanOptions): KeePassPlan {
  const includeRecycleBin = options.includeRecycleBin ?? false
  const index = indexExisting(existing, options.space, options.parentId ?? null)
  const credentialCandidates = existingLoginsInScope(existing, options.space, options.parentId ?? null)
  const seen = new Map<string, number>()
  for (const entry of document.entries) { const key = entryPathKey(entry); seen.set(key, (seen.get(key) ?? 0) + 1) }
  // One vault item answers one source entry: two entries overwriting the same item would lose the first one.
  // Same-path matches are claimed first, so an entry elsewhere with the same credentials cannot take them.
  const claimed = new Set<string>()
  const claim = (candidate: VaultEntry | undefined) => { if (candidate) claimed.add(candidate.id); return candidate }
  const isExcluded = (entry: KeePassEntry) => entry.inRecycleBin && !includeRecycleBin
  const pathConflicts = document.entries.map((entry) => isExcluded(entry) ? undefined
    : claim(index.get(`${keePassItemKind(entry)}:${entryPathKey(entry)}`)?.find((candidate) => !claimed.has(candidate.id))))
  const rows: KeePassPlanRow[] = document.entries.map((entry, position) => {
    const key = entryPathKey(entry)
    const excluded = isExcluded(entry)
    const conflictWith = pathConflicts[position] ?? (excluded || keePassItemKind(entry) !== 'login' ? undefined
      : claim(credentialCandidates.find((candidate) => !claimed.has(candidate.id) && hasSameSiteAndUsername(entry, candidate))))
    return {
      entry, fullPath: [...entry.groupPath, entry.title || t('(無題)')].join(' / '), conflictWith,
      duplicateInSource: (seen.get(key) ?? 0) > 1, identical: conflictWith ? hasSameCredentials(entry, conflictWith) : false, excluded,
      attachmentsTaken: [], attachmentsLeft: [],
    }
  })
  const groups = document.groups.filter((group) => includeRecycleBin || !group.inRecycleBin)
  const active = rows.filter((row) => !row.excluded)
  planAttachments(active, options.attachmentRoomBytes ?? ATTACHMENT_MAX_SPACE_BYTES)
  const attachmentNames = active.flatMap((row) => row.attachmentsLeft.map((name) => `${row.fullPath}: ${name}`))
  const sourceIds = new Map(active.map((row) => [row.entry.uuid, row.entry.uuid]))
  const missingReferences = active.reduce((count, row) => count + referenceValues(row.entry)
    .filter((value) => rewriteFieldReferenceIds(value, sourceIds).missingIds.length > 0).length, 0)
  return {
    document, rows, groups,
    stats: {
      groups: groups.length, entries: active.length, totp: active.filter((row) => row.entry.otp).length, totpErrors: active.filter((row) => row.entry.otpError).length,
      attachmentsImported: active.reduce((sum, row) => sum + row.attachmentsTaken.length, 0),
      attachmentsSkipped: attachmentNames.length, attachmentNames, duplicates: active.filter((row) => row.duplicateInSource).length,
      conflicts: active.filter((row) => row.conflictWith).length, recycleBinEntries: rows.filter((row) => row.entry.inRecycleBin).length,
      historyEntries: active.reduce((sum, row) => sum + row.entry.historyCount, 0),
      missingReferences,
    },
  }
}

/**
 * Decide which attached files come along: each must have content (KDBX), fit the per-file limit and
 * still fit the room left in the space, in source order. The same content counts once.
 */
function planAttachments(rows: KeePassPlanRow[], roomBytes: number): void {
  let room = roomBytes
  const stored = new Set<string>()
  for (const row of rows) {
    const files = row.entry.attachmentFiles
    // XML and CSV carry names only; a KDBX entry with no files has none either.
    if (!files) row.attachmentsLeft = [...row.entry.attachments]
    for (const file of files ?? []) {
      const prepared = file.prepared
      if (!prepared || file.size > ATTACHMENT_MAX_FILE_BYTES) { row.attachmentsLeft.push(file.name); continue }
      const cost = stored.has(prepared.attachment.sha256) ? 0 : file.size
      if (cost > room) { row.attachmentsLeft.push(file.name); continue }
      room -= cost
      stored.add(prepared.attachment.sha256)
      row.attachmentsTaken.push(prepared.attachment)
    }
    // The item icon shares the space's content pool, so it counts against the same room.
    const icon = row.entry.customIcon
    if (icon) {
      const cost = stored.has(icon.id) ? 0 : icon.size
      if (cost <= room) { room -= cost; stored.add(icon.id); row.customIconTaken = icon.id }
    }
  }
}

export interface KeePassApplyOptions extends KeePassPlanOptions {
  conflict: ConflictChoice
  now?: () => string
  /** File sync: the result goes back to the same file, so no import note or import tag is written into the item. */
  sync?: boolean
  /** Vault ids already decided for source UUIDs, so references between separately applied entries stay valid. */
  vaultIds?: ReadonlyMap<string, string>
}
export interface KeePassApplyResult {
  entries: VaultEntry[]; added: number; overwritten: number; skipped: number; groupsCreated: number
  /** Content of the files attached to imported items; saved into the target space with them. */
  attachmentBlobs: AttachmentBlob[]
}

const isHttpUrl = (url: string) => /^https?:\/\//i.test(url)

/**
 * The primary URL and URL rules after import. http(s) URLs take priority: when KeePass's main URL is not http
 * (`androidapp://` and the like) and an additional URL is https, that https URL becomes `entry.url` and is
 * also added to urlRules (so the extension can match it). With no http(s) URL, the main URL (or else the
 * first additional URL) is kept as it is.
 */
export function canonicalKeePassUrls(entry: KeePassEntry): { url: string; urlRules?: UrlRule[] } {
  const all = [entry.url, ...entry.extraUrls].filter((url) => url.trim() !== '')
  const httpUrls = [...new Set(all.filter(isHttpUrl))]
  if (httpUrls.length === 0) return { url: all[0] ?? '' }
  const url = httpUrls[0]
  if (httpUrls.length === 1 && isHttpUrl(entry.url)) return { url }
  return { url, urlRules: httpUrls.map((item) => ({ id: crypto.randomUUID(), url: item, mode: 'host' as const })) }
}

function buildDescription(entry: KeePassEntry, attachmentsLeft: readonly string[]): string {
  const lines: string[] = []
  if (entry.notes.trim()) lines.push(entry.notes.trimEnd())
  const meta: string[] = []
  if (entry.created) meta.push(t('KeePass 作成日: {value}', { value: entry.created.slice(0, 10) }))
  if (entry.historyCount > 0) meta.push(t('KeePass 履歴 {historyCount}件 (最新のみ取込)', { historyCount: entry.historyCount }))
  if (attachmentsLeft.length > 0) meta.push(t('KeePass 添付 {count}件は未取込: {value}', { count: attachmentsLeft.length, value: attachmentsLeft.join(', ') }))
  if (entry.otpError) meta.push(t('TOTP 未取込: {otpError}', { otpError: entry.otpError }))
  if (meta.length > 0) lines.push(meta.join('\n'))
  return lines.join('\n\n')
}

function referenceValues(entry: KeePassEntry): string[] {
  return [entry.title, entry.username, entry.password, entry.url, entry.notes, entry.otp, ...entry.extraUrls, ...entry.custom.map((field) => field.value)]
}

function rewriteKeePassEntryReferences(entry: KeePassEntry, ids: ReadonlyMap<string, string>): KeePassEntry {
  const rewrite = (value: string) => rewriteFieldReferenceIds(value, ids).value
  return {
    ...entry,
    title: rewrite(entry.title), username: rewrite(entry.username), password: rewrite(entry.password), url: rewrite(entry.url),
    notes: rewrite(entry.notes), otp: rewrite(entry.otp), extraUrls: entry.extraUrls.map(rewrite),
    custom: entry.custom.map((field) => ({ ...field, value: rewrite(field.value) })),
  }
}

export function keePassEntryToFields(entry: KeePassEntry): CredentialField[] {
  const metadata = keyVaultKdbxMetadata(entry)
  if (metadata) {
    const byKey = new Map(entry.custom.map((field) => [field.key, field]))
    const mapped = metadata.fields.map((field): CredentialField | null => {
      const source = byKey.get(field.key)
      const label = field.label ?? field.key
      return source ? { id: crypto.randomUUID(), label, purpose: field.purpose, value: source.value,
        sensitive: field.sensitive, autofill: field.autofill } : null
    }).filter((field): field is CredentialField => Boolean(field))
    const mappedKeys = new Set(metadata.fields.map((field) => field.key))
    const additional = entry.custom.filter((field) => field.key !== KEY_VAULT_KDBX_METADATA_FIELD && field.key !== KEY_VAULT_KDBX_SIGNIN_WITH_FIELD
      && field.key !== KEY_VAULT_KDBX_SIGNIN_ACCOUNT_FIELD && !mappedKeys.has(field.key)).map((field) => ({
      id: crypto.randomUUID(), label: field.key, purpose: field.protected ? 'secret' as const : 'text' as const,
      value: field.value, sensitive: field.protected, autofill: false,
    }))
    return [...mapped, ...additional]
  }
  if (isKeePassPasskey(entry)) {
    const byKey = new Map(entry.custom.map((field) => [field.key, field.value]))
    const specs = [
      ['passkey-rp-id', /* i18n-data */ 'サイト'], ['passkey-username', /* i18n-data */ '利用者名'], ['passkey-user-handle', /* i18n-data */ '利用者の ID'],
      ['passkey-credential-id', /* i18n-data */ '資格情報の ID'], ['passkey-private-key', /* i18n-data */ '秘密鍵'],
    ] as const
    return [...specs.map(([purpose, label]) => ({ id: crypto.randomUUID(), label, purpose, value: byKey.get(KPEX_PASSKEY_FIELDS[purpose]) ?? '',
      sensitive: purpose === 'passkey-private-key', autofill: false })),
    { id: crypto.randomUUID(), label: /* i18n-data */ '署名の回数', purpose: 'passkey-sign-count', value: '0', sensitive: false, autofill: false }]
  }
  const fields: CredentialField[] = [
    { id: crypto.randomUUID(), label: /* i18n-data */ 'ログインID', purpose: 'username', value: entry.username, sensitive: false, autofill: true },
    { id: crypto.randomUUID(), label: /* i18n-data */ 'パスワード', purpose: 'password', value: entry.password, sensitive: true, autofill: true },
  ]
  if (entry.otp) fields.push({ id: crypto.randomUUID(), label: /* i18n-data */ 'ワンタイムコード (TOTP)', purpose: 'otp-secret', value: entry.otp, sensitive: true, autofill: true })
  for (const custom of entry.custom) {
    if (custom.key === KEY_VAULT_KDBX_SIGNIN_WITH_FIELD || custom.key === KEY_VAULT_KDBX_SIGNIN_ACCOUNT_FIELD) continue
    const purpose = custom.protected ? 'secret' : 'text'
    fields.push({ id: crypto.randomUUID(), label: custom.key, purpose, value: custom.value, sensitive: custom.protected, autofill: false })
  }
  return fields
}

function keePassSignInWith(entry: KeePassEntry) {
  const byKey = new Map(entry.custom.map((field) => [field.key, field.value]))
  return normalizeSignInWith({
    provider: byKey.get(KEY_VAULT_KDBX_SIGNIN_WITH_FIELD),
    accountLabel: byKey.get(KEY_VAULT_KDBX_SIGNIN_ACCOUNT_FIELD),
  })
}

/** KeePass and XML may rewrite line endings; that alone is not a change. */
const keepText = (previous: string, next: string) => previous.replace(/\r\n?/g, '\n') === next.replace(/\r\n?/g, '\n') ? previous : next

/** The item's tags after an overwrite. KeePass splits a tag at `;`, `,` or `:`, so a split tag still counts as present. */
function overwriteTags(incoming: readonly string[], previous: readonly string[]): string[] {
  const left = new Set(incoming)
  const kept = previous.filter((tag) => {
    const parts = incoming.includes(tag) ? [tag] : tag.split(/[;,:]/).map((part) => part.trim()).filter(Boolean)
    if (!parts.length || !parts.every((part) => incoming.includes(part))) return false
    for (const part of parts) left.delete(part)
    return true
  })
  return [...kept, ...left]
}

function overwriteUrls(entry: KeePassEntry, previous: VaultEntry): Pick<VaultEntry, 'url' | 'urlRules'> {
  const written = portableExtraUrls(previous)
  // Files written before KP2A_URL was exported have no extra URLs at all, so their absence is not a removal.
  const sameExtras = entry.extraUrls.length === 0 || (entry.extraUrls.length === written.length && entry.extraUrls.every((url) => written.includes(url)))
  if (entry.url.trim() === previous.url.trim() && sameExtras) return { url: previous.url, urlRules: previous.urlRules }
  const { url, urlRules } = canonicalKeePassUrls(entry)
  if (!urlRules) return { url, urlRules: previous.urlRules }
  const wanted = new Set([entry.url.trim(), ...entry.extraUrls])
  const kept = previous.urlRules?.filter((rule) => wanted.has(rule.url.trim())) ?? []
  return { url, urlRules: [...kept, ...urlRules.filter((rule) => !kept.some((item) => item.url.trim() === rule.url.trim()))] }
}

function overwriteAutoTypeRules(entry: KeePassEntry, previous: VaultEntry): AutoTypeRule[] | undefined {
  const incoming = entry.autoTypeAssociations
  if (!incoming?.length) return previous.autoTypeRules
  const written = portableAutoTypeRules(previous).rules
  const same = (rule: AutoTypeRule, item: typeof incoming[number]) => rule.windowTitle === item.window && rule.sequence === item.sequence
  if (written.length === incoming.length && written.every((rule, index) => same(rule, incoming[index]!) && rule.enabled === incoming[index]!.enabled)) return previous.autoTypeRules
  return [...(previous.autoTypeRules ?? []).filter((rule) => !written.includes(rule)), ...incoming.map((item) => ({
    ...(written.find((rule) => same(rule, item)) ?? { id: crypto.randomUUID(), windowTitle: item.window, sequence: item.sequence }), enabled: item.enabled,
  }))]
}

/** KeePass holds the name of the linked account only; the link itself stays while that name is unchanged. */
function overwriteSignInWith(entry: KeePassEntry, previous: VaultEntry, existing: readonly VaultEntry[]): VaultEntry['signInWith'] {
  const incoming = keePassSignInWith(entry)
  if (!incoming || !previous.signInWith) return incoming
  const account = signInAccountDisplay(previous, existing)
  const written = normalizeSignInWith({ provider: previous.signInWith.provider, ...(account.state === 'unspecified' ? {} : { accountLabel: account.label }) })
  return written?.provider === incoming.provider && written.accountLabel === incoming.accountLabel ? previous.signInWith : incoming
}

/**
 * The fields of an overwritten item: each value goes back into the field it was written from, so labels,
 * purposes, order and ids stay. A field the file could hold but lacks is dropped, unless `keepMissing`.
 */
function overwriteFields(entry: KeePassEntry, previous: VaultEntry, keepMissing: boolean): CredentialField[] {
  const incoming = keePassEntryToFields(entry)
  const unused = new Set(incoming)
  const take = (matches: (field: CredentialField) => boolean) => {
    const found = incoming.find((field) => unused.has(field) && matches(field))
    if (found) unused.delete(found)
    return found
  }
  const update = (field: CredentialField, next: CredentialField): CredentialField =>
    ({ ...field, value: keepText(field.value, next.value), sensitive: field.sensitive || next.sensitive })
  if (keePassItemKind(entry) !== 'login') {
    const partial = keepMissing || !keyVaultKdbxMetadata(entry)
    const kept = previous.fields.flatMap((field) => {
      const next = take((item) => item.purpose === field.purpose && item.label === field.label)
        ?? (field.purpose === 'text' || field.purpose === 'secret' ? undefined : take((item) => item.purpose === field.purpose))
      if (!next) return partial || !field.value || field.purpose === 'env-registration' ? [field] : []
      // A signature count that goes backwards makes sites refuse the passkey.
      if (field.purpose === 'passkey-sign-count' && Number(next.value) < Number(field.value)) return [field]
      return [update(field, next)]
    })
    return [...kept, ...unused]
  }
  const columns = portableFields(previous)
  const names = [keePassFieldNames(previous, (text) => text), keePassFieldNames(previous, englishText)]
  // An item that signs in through a provider is written without its credentials.
  const withoutCredentials = Boolean(keePassSignInWith(entry)) && !entry.username && !entry.password && !entry.otp
  // A TOTP value that cannot be read stays a plain `otp` string; it is still the saved one.
  if (entry.otpError) take((item) => item.label.toLowerCase() === 'otp' && item.value === columns.totp?.value)
  const username = take((item) => item.purpose === 'username')!, password = take((item) => item.purpose === 'password')!
  const otp = take((item) => item.purpose === 'otp-secret')
  const kept = previous.fields.flatMap((field) => {
    if (field === columns.username) return [withoutCredentials ? field : update(field, username)]
    if (field === columns.password) return [withoutCredentials ? field : update(field, password)]
    if (field === columns.totp) {
      if (!otp) return keepMissing || entry.otpError || withoutCredentials || !field.value ? [field] : []
      return [sameOtp(field.value, entry) ? field : update(field, otp)]
    }
    const written = names.map((map) => map.get(field))
    const next = take((item) => written[0] === undefined ? item.label === field.label : written.includes(item.label))
    if (next) return [update(field, next)]
    return keepMissing || written[0] === undefined ? [field] : []
  })
  return [
    ...(!columns.username && username.value ? [username] : []), ...(!columns.password && password.value ? [password] : []),
    ...kept, ...(otp && !columns.totp ? [otp] : []), ...unused,
  ]
}

/** Reading a file completes a TOTP value (issuer, account), so the saved value is completed the same way before comparing. */
function sameOtp(saved: string, entry: KeePassEntry): boolean {
  return saved === entry.otp || normalizeKeePassOtp([{ key: 'otp', value: saved, protected: true }], entry.title, entry.username).otp === entry.otp
}

/** What the notes of a synced or overwritten item say about data that could not come along; nothing when all of it did. */
function syncedDescription(entry: KeePassEntry, previous: VaultEntry, attachmentsLeft: readonly string[]): string {
  const known = new Set(previous.attachments?.map((item) => item.name))
  const missing = buildDescription({ ...entry, notes: '', created: undefined, historyCount: 0,
    otpError: portableFields(previous).totp ? undefined : entry.otpError }, attachmentsLeft.filter((name) => !known.has(name)))
  return !missing || entry.notes.includes(missing) ? entry.notes : [entry.notes.trimEnd(), missing].filter(Boolean).join('\n\n')
}

/** An exported expiry day is written as 00:00 UTC; any other instant is a KeePass time and means the local day. */
function expiryDay(instant: string | undefined): string | undefined {
  if (!instant) return undefined
  return instant.endsWith('T00:00:00.000Z') ? instant.slice(0, 10) : localDayOfInstant(instant)
}

/** Applies a previewed plan to the KagiHub entry array. Returns the new array of all entries. */
export function applyKeePassImport(plan: KeePassPlan, existing: VaultEntry[], options: KeePassApplyOptions): KeePassApplyResult {
  const now = options.now ?? (() => new Date().toISOString())
  const index = indexExisting(existing, options.space, options.parentId ?? null)
  let entries = [...existing]
  let groupsCreated = 0, added = 0, overwritten = 0, skipped = 0
  const groupIds = new Map<string, string>()
  const ensureGroup = (path: string[]): string | null => {
    if (path.length === 0) return options.parentId ?? null
    const key = pathKey(path)
    const cached = groupIds.get(key); if (cached) return cached
    const found = index.get(`group:${key}`)?.[0]
    if (found) { groupIds.set(key, found.id); return found.id }
    const parentId = ensureGroup(path.slice(0, -1))
    const group: VaultEntry = { id: crypto.randomUUID(), parentId, kind: 'group', title: path[path.length - 1], description: '', environment: 'other', ownerLabel: '', url: '', fields: [], tags: [t('KeePass取込')], favorite: false, updatedAt: now(), space: options.space }
    entries.push(group); groupsCreated += 1; groupIds.set(key, group.id); return group.id
  }
  for (const group of plan.groups) ensureGroup(group.path)
  const keepBothUsed = new Set<string>()
  const blobsBySha = new Map(plan.rows.flatMap((row) => [...(row.entry.attachmentFiles ?? [])
    .flatMap((file) => file.prepared ? [[file.prepared.blob.id, file.prepared.blob] as const] : []),
  ...(row.entry.customIcon ? [[row.entry.customIcon.id, row.entry.customIcon.blob] as const] : [])]))
  const attachmentBlobs = new Map<string, AttachmentBlob>()
  const targetIds = new Map(options.vaultIds)
  for (const row of plan.rows) {
    if (row.excluded) continue
    const conflict = row.conflictWith
    targetIds.set(row.entry.uuid, conflict && options.conflict !== 'keep-both' ? conflict.id : options.vaultIds?.get(row.entry.uuid) ?? crypto.randomUUID())
  }
  for (const row of plan.rows) {
    if (row.excluded) continue
    const entry = rewriteKeePassEntryReferences(row.entry, targetIds)
    let title = entry.title || t('(無題)')
    const conflict = row.conflictWith
    if (conflict && options.conflict === 'skip') {
      if (row.identical) {
        const tags = [...new Set([...conflict.tags, ...entry.tags, t('KeePass取込'), ...sourceTag(plan.document.sourceName)])]
        entries = entries.map((item) => item.id === conflict.id ? { ...item, tags } : item)
      }
      skipped += 1
      continue
    }
    const parentId = ensureGroup(entry.groupPath)
    if (conflict && options.conflict === 'keep-both') {
      let suffix = 2
      const siblings = new Set(entries.filter((item) => item.parentId === parentId && item.space === options.space).map((item) => item.title.toLowerCase()))
      while (siblings.has(`${title} (KeePass ${suffix})`.toLowerCase()) || keepBothUsed.has(`${parentId}:${title} (KeePass ${suffix})`)) suffix += 1
      title = `${title} (KeePass ${suffix})`; keepBothUsed.add(`${parentId}:${title}`)
    }
    const previous = conflict && options.conflict === 'overwrite' ? conflict : undefined
    const metadata = keyVaultKdbxMetadata(entry)
    const { url, urlRules } = previous ? overwriteUrls(entry, previous) : canonicalKeePassUrls(entry)
    const csv = plan.document.format === 'csv'
    const signInWith = previous ? overwriteSignInWith(entry, previous, existing) ?? (csv ? previous.signInWith : undefined) : keePassSignInWith(entry)
    // A KeePass color wins; an entry without one keeps the color already on an overwritten item.
    const color = nearestEntryColor(entry.backgroundColor) ?? previous?.color
    const autoTypeRules = previous ? overwriteAutoTypeRules(entry, previous) : entry.autoTypeAssociations?.map((association) => ({
      id: crypto.randomUUID(), windowTitle: association.window, sequence: association.sequence, enabled: association.enabled,
    }))
    // KeePass knows hidden or not; the exact-host setting is ours and stays while the item is not hidden.
    const browserFill = previous?.browserFill && (!entry.browserFill || (entry.browserFill.mode === 'never') === (previous.browserFill.mode === 'never'))
      ? previous.browserFill : entry.browserFill && { mode: entry.browserFill.mode }
    const importTags = options.sync || previous || metadata ? [] : [t('KeePass取込'), ...sourceTag(plan.document.sourceName)]
    const entryTags = previous ? csv ? previous.tags : overwriteTags(entry.tags, previous.tags) : entry.tags
    const day = expiryDay(entry.expires)
    const expiresAt = csv || (day && previous?.expiresAt?.slice(0, 10) === day) ? previous?.expiresAt : day
    const description = previous ? syncedDescription(entry, previous, row.attachmentsLeft)
      : metadata && row.attachmentsLeft.length === 0 ? entry.notes : buildDescription(entry, row.attachmentsLeft)
    // An overwrite starts from the item as it is: KeePass has no place for most marks (archived, fill-only,
    // a pending site change, search terms and so on), so their absence in the file says nothing.
    const { url: _url, urlRules: _urlRules, autoTypeRules: _autoTypeRules, signInWith: _signInWith, browserFill: _browserFill,
      expiresAt: _expiresAt, passwordChangedAt: _passwordChangedAt, ...base } = previous ?? {} as Partial<VaultEntry>
    const vaultEntry: VaultEntry = {
      ...base,
      id: previous?.id ?? targetIds.get(row.entry.uuid)!, parentId, kind: keePassItemKind(entry), title: previous ? keepText(previous.title, title) : title,
      ...(color ? { color } : {}),
      // The mark only ever adds protection: an entry without it keeps the mark already on an overwritten item.
      ...(entry.reprompt === true ? { reprompt: true } : {}),
      description: previous ? keepText(previous.description, description) : description,
      environment: metadata?.environment ?? previous?.environment ?? 'other',
      ownerLabel: metadata?.ownerLabel ?? previous?.ownerLabel ?? '', url, ...(urlRules ? { urlRules } : {}),
      ...(autoTypeRules?.length ? { autoTypeRules } : {}),
      ...(signInWith ? { signInWith } : {}),
      ...(browserFill ? { browserFill } : {}),
      fields: previous ? overwriteFields(entry, previous, csv) : keePassEntryToFields(entry), tags: [...new Set([...entryTags, ...importTags])],
      favorite: metadata?.favorite ?? previous?.favorite ?? false,
      ...(expiresAt ? { expiresAt } : {}),
      ...(!previous?.createdAt && (metadata || isKeePassPasskey(entry)) && entry.created ? { createdAt: entry.created } : {}),
      updatedAt: entry.modified ?? now(), space: options.space,
    }
    // Files already on an overwritten item stay; the imported ones it lacks are added after them.
    const ownFiles = previous?.attachments?.map((item) => item.sha256) ?? []
    const newFiles = row.attachmentsTaken.filter((item) => {
      const own = ownFiles.indexOf(item.sha256)
      if (own >= 0) ownFiles.splice(own, 1)
      return own < 0
    })
    const attachments = [...(previous?.attachments ?? []), ...newFiles.map((item) => ({ ...item, id: crypto.randomUUID() }))]
    if (attachments.length) vaultEntry.attachments = attachments
    for (const attachment of row.attachmentsTaken) {
      const blob = blobsBySha.get(attachment.sha256)
      if (blob) attachmentBlobs.set(blob.id, blob)
    }
    // An imported icon replaces the one on an overwritten item; without one the item keeps its own.
    const customIcon = row.customIconTaken ?? previous?.customIcon
    if (customIcon) vaultEntry.customIcon = customIcon
    const iconBlob = row.customIconTaken ? blobsBySha.get(row.customIconTaken) : undefined
    if (iconBlob) attachmentBlobs.set(iconBlob.id, iconBlob)
    // The update deadline: a kept password keeps its change day; an imported one counts from entry.modified.
    if (previous?.passwordChangedAt && entryField(previous, 'password') === entryField(vaultEntry, 'password')) {
      vaultEntry.passwordChangedAt = previous.passwordChangedAt
    }
    if (previous) { entries = entries.map((item) => item.id === previous.id ? vaultEntry : item); overwritten += 1 }
    else { entries.push(vaultEntry); added += 1 }
  }
  return { entries, added, overwritten, skipped, groupsCreated, attachmentBlobs: [...attachmentBlobs.values()] }
}

// ---------------------------------------------------------------- verify

export interface KeePassVerifyMismatch { fullPath: string; field: string; reason: string }
export interface KeePassVerifyResult {
  ok: boolean
  expectedEntries: number
  foundEntries: number
  expectedGroups: number
  foundGroups: number
  /** Number of fields compared (confirmed to have matching SHA-256). */
  fieldsChecked: number
  mismatches: KeePassVerifyMismatch[]
}

/** After import, rereads the source file and verifies (on device) the entry count and each field's SHA-256
 * in KagiHub. */
export async function verifyKeePassImport(document: KeePassDocument, vault: VaultEntry[], options: KeePassPlanOptions & { conflict?: ConflictChoice }): Promise<KeePassVerifyResult> {
  const includeRecycleBin = options.includeRecycleBin ?? false
  const index = indexExisting(vault, options.space, options.parentId ?? null)
  const expectedGroups = document.groups.filter((group) => includeRecycleBin || !group.inRecycleBin)
  const mismatches: KeePassVerifyMismatch[] = []
  let foundGroups = 0, foundEntries = 0, fieldsChecked = 0
  const used = new Set<string>()
  for (const group of expectedGroups) { if (index.has(`group:${pathKey(group.path)}`)) foundGroups += 1; else mismatches.push({ fullPath: group.path.join(' / '), field: 'group', reason: t('グループが見つかりません') }) }
  const expected = document.entries.filter((entry) => includeRecycleBin || !entry.inRecycleBin)
  for (const entry of expected) {
    const fullPath = [...entry.groupPath, entry.title || t('(無題)')].join(' / ')
    const key = `${keePassItemKind(entry)}:${entryPathKey(entry)}`
    // Among candidates with the same full path (source duplicates, `Title (KeePass n)` when keeping both),
    // find one not yet matched whose fields all agree
    const candidates = [...(index.get(key) ?? [])]
    if (options.conflict === 'keep-both') for (const [candidateKey, items] of index) if (candidateKey.startsWith(`${key} (keepass `)) candidates.push(...items)
    const unused = candidates.filter((candidate) => !used.has(candidate.id))
    let found: VaultEntry | undefined
    for (const candidate of unused) { if ((await compareFields(entry, candidate)).length === 0) { found = candidate; break } }
    if (!found) found = unused[0]
    if (found) used.add(found.id)
    if (!found) { mismatches.push({ fullPath, field: 'entry', reason: options.conflict === 'skip' ? t('スキップされたか見つかりません') : t('エントリが見つかりません') }); continue }
    foundEntries += 1
    const diffs = await compareFields(entry, found)
    fieldsChecked += 2 + (entry.otp ? 1 : 0) + entry.custom.length + (canonicalKeePassUrls(entry).url ? 1 : 0)
    for (const diff of diffs) mismatches.push({ fullPath, ...diff })
  }
  return { ok: mismatches.length === 0 && foundEntries === expected.length, expectedEntries: expected.length, foundEntries, expectedGroups: expectedGroups.length, foundGroups, fieldsChecked, mismatches }
}

async function compareFields(entry: KeePassEntry, found: VaultEntry): Promise<Array<{ field: string; reason: string }>> {
  const diffs: Array<{ field: string; reason: string }> = []
  const check = async (field: string, expected: string, actual: string) => {
    if (await sha256Hex(utf8(expected)) !== await sha256Hex(utf8(actual))) {
      diffs.push({ field, reason: t('SHA-256 不一致') })
    }
  }
  const expectedUrl = canonicalKeePassUrls(entry).url
  if (expectedUrl) await check('URL', expectedUrl.trim(), found.url.trim())
  if (keePassItemKind(entry) !== 'login') {
    for (const field of keePassEntryToFields(entry)) {
      // An overwritten passkey keeps the higher signature count.
      if (field.purpose === 'passkey-sign-count') continue
      const saved = found.fields.filter((item) => item.purpose === field.purpose && item.label === field.label)
      await check(field.label, field.value, (saved.find((item) => item.value === field.value) ?? saved[0])?.value ?? '')
    }
    return diffs
  }
  const columns = portableFields(found)
  const signInWith = keePassSignInWith(entry)
  // An item that signs in through a provider may keep credentials the file does not carry.
  if (!signInWith || entry.username) await check('UserName', entry.username, columns.username?.value ?? '')
  if (!signInWith || entry.password) await check('Password', entry.password, columns.password?.value ?? '')
  if (entry.otp) {
    const saved = columns.totp?.value ?? ''
    await check('otp', entry.otp, sameOtp(saved, entry) ? entry.otp : saved)
  }
  const names = [keePassFieldNames(found, (text) => text), keePassFieldNames(found, englishText)]
  for (const custom of entry.custom) {
    if (custom.key === KEY_VAULT_KDBX_SIGNIN_WITH_FIELD) {
      if (signInWith) await check(custom.key, signInWith.provider, found.signInWith?.provider ?? '')
      continue
    }
    if (custom.key === KEY_VAULT_KDBX_SIGNIN_ACCOUNT_FIELD) {
      // A kept link shows the linked item's name, which is what the file holds.
      if (signInWith && !found.signInWith?.accountEntryId) await check(custom.key, signInWith.accountLabel ?? '', found.signInWith?.accountLabel ?? '')
      continue
    }
    const saved = found.fields.find((item) => names.some((map) => map.get(item) === custom.key)) ?? found.fields.find((item) => item.label === custom.key)
    await check(custom.key, custom.value, saved?.value ?? '')
  }
  return diffs
}
