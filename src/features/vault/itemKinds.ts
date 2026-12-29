/**
 * The item kinds besides logins and folders. Every kind is described here so storage, search, forms,
 * detail views and expiry notices all use the same field contract.
 *
 * Every value lives in the entry's `fields` under a purpose of its own. That is what keeps them safe
 * in an older app: it copies `fields` and `kind` as they are, but rebuilds each entry from the members
 * it knows, so a new top-level member would be lost on its next save.
 *
 * None of these kinds is a login. The browser extension, Auto-Type, the password checks and the
 * breach lookups all select `kind === 'login'`, so nothing here ever leaves the device.
 */
import { completePath, indexBySpace } from '../security/passwordSecurity'
import { daysUntil, type ExpiryFieldPurpose, formatCalendarDay, normalizeCardExpiry, readExpiryDay } from './expiryDay'
import type { CredentialField, EntryKind, Environment, ItemFieldPurpose, SpaceKind, VaultEntry } from './types'
import { en } from '../../i18n/en'
import { t, tKey } from '../../i18n/translate'

export { normalizeCardExpiry }

const environmentLabels = { local: tKey('ローカル'), lan: tKey('LAN'), cloud: tKey('クラウド'), customer: tKey('顧客環境'), other: tKey('その他') }

export function environmentLabel(environment: Environment): string {
  return t(environmentLabels[environment])
}

export type ItemKind = 'note' | 'card' | 'identity' | 'license' | 'bank' | 'wifi' | 'server' | 'env' | 'ssh-key' | 'client-certificate' | 'passkey'

export interface ItemFieldSpec {
  purpose: ItemFieldPurpose
  label: string
  /** Masked in the detail, copied through the 30-second clipboard guard. */
  sensitive: boolean
  input: 'multiline' | 'text' | 'card-number' | 'card-expiry' | 'date' | 'digits' | 'checkbox' | 'wifi-security' | 'bank-account-type' | 'env-name' | 'env-target'
  placeholder?: string
  defaultValue?: string
  /** A key may be replaced but never revealed by the editor's eye button. */
  revealable?: boolean
}

export interface ItemKindSpec {
  label: string
  fields: ItemFieldSpec[]
  /** The field whose date the expiry notice watches. */
  expiry?: ExpiryFieldPurpose
}

export const ITEM_KIND_SPECS: Record<ItemKind, ItemKindSpec> = {
  note: { label: tKey('秘密のメモ'), fields: [
    { purpose: 'note-body', label: tKey('本文'), sensitive: false, input: 'multiline' },
  ] },
  card: { label: tKey('クレジットカード'), expiry: 'card-expiry', fields: [
    { purpose: 'card-holder', label: tKey('名義'), sensitive: false, input: 'text', placeholder: 'TARO YAMADA' },
    { purpose: 'card-number', label: tKey('カード番号'), sensitive: true, input: 'card-number' },
    { purpose: 'card-expiry', label: tKey('有効期限'), sensitive: false, input: 'card-expiry', placeholder: 'MM/YY' },
    { purpose: 'card-cvc', label: tKey('セキュリティコード'), sensitive: true, input: 'digits' },
    { purpose: 'card-pin', label: tKey('暗証番号'), sensitive: true, input: 'digits' },
  ] },
  identity: { label: tKey('身分証・資格'), expiry: 'id-expiry', fields: [
    { purpose: 'id-type', label: tKey('種類の名前'), sensitive: false, input: 'text', placeholder: tKey('運転免許証・在留カード・資格証 など') },
    { purpose: 'id-name', label: tKey('氏名'), sensitive: false, input: 'text' },
    { purpose: 'id-number', label: tKey('番号'), sensitive: true, input: 'text' },
    { purpose: 'id-issued', label: tKey('交付日'), sensitive: false, input: 'date' },
    { purpose: 'id-expiry', label: tKey('有効期限'), sensitive: false, input: 'date' },
    { purpose: 'id-issuer', label: tKey('発行元'), sensitive: false, input: 'text' },
  ] },
  license: { label: tKey('ソフトのライセンス'), expiry: 'license-expiry', fields: [
    { purpose: 'license-product', label: tKey('製品名'), sensitive: false, input: 'text' },
    { purpose: 'license-key', label: tKey('ライセンスキー'), sensitive: true, input: 'text' },
    { purpose: 'license-registered-name', label: tKey('登録先の名前'), sensitive: false, input: 'text' },
    { purpose: 'license-purchased', label: tKey('購入日'), sensitive: false, input: 'date' },
    { purpose: 'license-expiry', label: tKey('期限'), sensitive: false, input: 'date' },
  ] },
  bank: { label: tKey('銀行口座'), fields: [
    { purpose: 'bank-name', label: tKey('銀行名'), sensitive: false, input: 'text' },
    { purpose: 'bank-branch', label: tKey('支店'), sensitive: false, input: 'text' },
    { purpose: 'bank-account-type', label: tKey('口座の種別'), sensitive: false, input: 'bank-account-type', defaultValue: tKey('普通') },
    { purpose: 'bank-account-number', label: tKey('口座番号'), sensitive: true, input: 'digits' },
    { purpose: 'bank-pin', label: tKey('暗証番号'), sensitive: true, input: 'digits' },
  ] },
  wifi: { label: 'Wi-Fi', fields: [
    { purpose: 'wifi-ssid', label: tKey('ネットワーク名（SSID）'), sensitive: false, input: 'text' },
    { purpose: 'wifi-security', label: tKey('暗号の方式'), sensitive: false, input: 'wifi-security', defaultValue: 'WPA2/WPA3-Personal' },
    { purpose: 'wifi-password', label: tKey('Wi-Fiのパスワード'), sensitive: true, input: 'text' },
    { purpose: 'wifi-hidden', label: tKey('隠しネットワーク'), sensitive: false, input: 'checkbox', defaultValue: 'false' },
  ] },
  server: { label: tKey('サーバー・データベース'), fields: [
    { purpose: 'server-type', label: tKey('種類'), sensitive: false, input: 'text', placeholder: tKey('MySQL・PostgreSQL・SSH など') },
    { purpose: 'server-host', label: tKey('ホスト'), sensitive: false, input: 'text' },
    { purpose: 'server-port', label: tKey('ポート'), sensitive: false, input: 'digits' },
    { purpose: 'server-database', label: tKey('データベース名'), sensitive: false, input: 'text' },
    { purpose: 'server-username', label: tKey('ユーザー名'), sensitive: false, input: 'text' },
    { purpose: 'server-password', label: tKey('パスワード'), sensitive: true, input: 'text' },
  ] },
  // Registered with the OS from the detail (osEnvironment.ts); the registration itself is kept in `env-registration`.
  env: { label: tKey('環境変数'), fields: [
    { purpose: 'env-name', label: tKey('変数の名前'), sensitive: false, input: 'env-name', placeholder: 'OPENAI_API_KEY' },
    { purpose: 'env-value', label: tKey('値'), sensitive: true, input: 'text' },
    { purpose: 'env-target', label: tKey('登録先'), sensitive: false, input: 'env-target' },
  ] },
  'ssh-key': { label: tKey('SSH の鍵'), fields: [
    { purpose: 'ssh-private-key', label: tKey('秘密鍵'), sensitive: true, input: 'multiline' },
    { purpose: 'ssh-public-key', label: tKey('公開鍵'), sensitive: false, input: 'multiline' },
    { purpose: 'ssh-fingerprint', label: tKey('指紋'), sensitive: false, input: 'text' },
    { purpose: 'ssh-key-type', label: tKey('鍵の種類'), sensitive: false, input: 'text' },
    { purpose: 'ssh-signing-capability', label: tKey('署名'), sensitive: false, input: 'text' },
  ] },
  'client-certificate': { label: tKey('電子証明書'), expiry: 'certificate-expiry', fields: [
    { purpose: 'certificate-password', label: tKey('取り出しのパスワード'), sensitive: true, input: 'text' },
    { purpose: 'certificate-subject', label: tKey('証明書の名義'), sensitive: false, input: 'text' },
    { purpose: 'certificate-issuer', label: tKey('発行元'), sensitive: false, input: 'text' },
    { purpose: 'certificate-expiry', label: tKey('有効期限'), sensitive: false, input: 'date' },
    { purpose: 'certificate-fingerprint', label: tKey('SHA-1 指紋'), sensitive: false, input: 'text' },
  ] },
  passkey: { label: tKey('パスキー'), fields: [
    { purpose: 'passkey-rp-id', label: tKey('サイト'), sensitive: false, input: 'text', placeholder: 'login.example.com' },
    { purpose: 'passkey-username', label: tKey('利用者名'), sensitive: false, input: 'text' },
    { purpose: 'passkey-user-handle', label: tKey('利用者の ID'), sensitive: false, input: 'text' },
    { purpose: 'passkey-credential-id', label: tKey('資格情報の ID'), sensitive: false, input: 'text' },
    { purpose: 'passkey-private-key', label: tKey('秘密鍵'), sensitive: true, input: 'text', revealable: false },
    { purpose: 'passkey-sign-count', label: tKey('署名の回数'), sensitive: false, input: 'digits', defaultValue: '0' },
  ] },
}

/** What an SSH key item stores about signing: always the key text, translated when shown. */
export const SSH_CAN_SIGN = tKey('署名に使えます')
export const SSH_CANNOT_SIGN = tKey('公開鍵と指紋だけを表示します。署名には使えません。')
/** Items made on an English screen before that kept the English text. */
const SSH_CAPABILITY_STORED_IN_ENGLISH: Record<string, string> = {
  [en[SSH_CAN_SIGN]]: SSH_CAN_SIGN, [en[SSH_CANNOT_SIGN]]: SSH_CANNOT_SIGN,
}

/** Where an environment variable may be registered. Only the Windows per-user environment for now. */
export const ENV_TARGET_WINDOWS_USER = 'windows-user'
export const ENV_TARGET_LABELS: Record<string, string> = { [ENV_TARGET_WINDOWS_USER]: tKey('Windows の利用者の環境変数') }
/** A stored choice in the display language. Values the form does not pick from a list come back as they are. */
export function itemChoiceText(kind: ItemKind, purpose: string, value: string): string {
  if (purpose === 'ssh-signing-capability') return t(SSH_CAPABILITY_STORED_IN_ENGLISH[value] ?? value)
  switch (ITEM_KIND_SPECS[kind].fields.find(field => field.purpose === purpose)?.input) {
    case 'checkbox': return value === 'true' ? t('はい') : t('いいえ')
    case 'bank-account-type':
    case 'wifi-security': return t(value)
    case 'env-target': return t(ENV_TARGET_LABELS[value || ENV_TARGET_WINDOWS_USER] ?? value)
    default: return value
  }
}

export const WIFI_SECURITY_OPTIONS = [
  'WPA2/WPA3-Personal', 'WPA3-Personal', 'WPA2-Personal', 'WPA-Personal',
  'WPA3-Enterprise', 'WPA2-Enterprise', 'WPA-Enterprise', 'WEP', tKey('なし'),
] as const
export const BANK_ACCOUNT_TYPE_OPTIONS = [tKey('普通'), tKey('当座'), tKey('貯蓄'), tKey('定期'), tKey('その他')] as const

export const DEFAULT_EXPIRY_NOTICE_DAYS = 90
/** How early the notice may start. A qualification's renewal course can need a year or more. */
export const EXPIRY_NOTICE_CHOICES = [30, 60, 90, 180, 365, 730] as const
const NOTICE_LABEL = tKey('期限の知らせ（日前）')

const ITEM_PURPOSES = new Set<string>([...Object.values(ITEM_KIND_SPECS).flatMap(spec => spec.fields.map(field => field.purpose)), 'expiry-notice-days', 'env-registration'])

export function isItemKind(kind: string | undefined): kind is ItemKind {
  return kind !== undefined && Object.hasOwn(ITEM_KIND_SPECS, kind)
}

export function isItemPurpose(purpose: string): purpose is ItemFieldPurpose {
  return ITEM_PURPOSES.has(purpose)
}

/** The label shown for any kind, folders and logins included. */
export function kindLabel(kind: EntryKind): string {
  if (isItemKind(kind)) return t(ITEM_KIND_SPECS[kind].label)
  return kind === 'group' ? t('フォルダー') : t('ログイン情報')
}

export function itemFieldValue(entry: Pick<VaultEntry, 'fields'>, purpose: ItemFieldPurpose): string {
  return entry.fields.find(field => field.purpose === purpose)?.value ?? ''
}

export function itemValuesFromEntry(entry: Pick<VaultEntry, 'fields'> | undefined): Partial<Record<ItemFieldPurpose, string>> {
  const values: Partial<Record<ItemFieldPurpose, string>> = {}
  for (const field of entry?.fields ?? []) if (isItemPurpose(field.purpose)) values[field.purpose] = field.value
  return values
}

/**
 * The item fields for a draft. Ids are kept by purpose so two devices that edited different fields
 * of one card merge field by field. Every field of the kind is kept, even empty, so the ids stay.
 */
export function itemFieldsFor(kind: ItemKind, values: Partial<Record<ItemFieldPurpose, string>>, previous: readonly CredentialField[]): CredentialField[] {
  const field = (purpose: ItemFieldPurpose, label: string, value: string, sensitive: boolean): CredentialField => ({
    id: previous.find(item => item.purpose === purpose)?.id ?? crypto.randomUUID(), label, purpose, value, sensitive, autofill: false,
  })
  const fields = ITEM_KIND_SPECS[kind].fields.map(spec => {
    const raw = values[spec.purpose] || spec.defaultValue || (spec.input === 'env-target' ? ENV_TARGET_WINDOWS_USER : '')
    const value = spec.input === 'card-expiry' ? normalizeCardExpiry(raw) ?? raw.trim() : spec.input === 'multiline' ? raw : raw.trim()
    return field(spec.purpose, spec.label, value, spec.sensitive)
  })
  const notice = values['expiry-notice-days']?.trim()
  if (ITEM_KIND_SPECS[kind].expiry && notice) fields.push(field('expiry-notice-days', NOTICE_LABEL, notice, false))
  // The OS registration is not edited in the form: it stays as it is until registered or removed again.
  const registration = kind === 'env' ? previous.find(item => item.purpose === 'env-registration') : undefined
  if (registration) fields.push({ ...registration })
  return fields
}

function digitsOf(value: string): string {
  return value.replace(/[\s-]/g, '')
}

/** The Luhn check every payment card number carries in its last digit; catches a single mistyped digit. */
export function luhnValid(value: string): boolean {
  const digits = digitsOf(value)
  if (!/^\d{12,19}$/.test(digits)) return false
  let sum = 0
  for (let index = 0; index < digits.length; index += 1) {
    let digit = Number(digits[digits.length - 1 - index])
    if (index % 2 === 1) { digit *= 2; if (digit > 9) digit -= 9 }
    sum += digit
  }
  return sum % 10 === 0
}

export type CardBrand = 'VISA' | 'Mastercard' | 'JCB' | 'AMEX' | 'Diners'

/** The international brand from the number's leading digits (the issuer ranges the brands publish). */
export function cardBrand(value: string): CardBrand | null {
  const digits = digitsOf(value)
  if (!/^\d+$/.test(digits)) return null
  if (/^3[47]/.test(digits)) return 'AMEX'
  if (/^35(2[89]|[3-8]\d)/.test(digits)) return 'JCB'
  if (/^3(0[0-5]|[689])/.test(digits)) return 'Diners'
  const four = Number(digits.slice(0, 4))
  if (/^5[1-5]/.test(digits) || (digits.length >= 4 && four >= 2221 && four <= 2720)) return 'Mastercard'
  if (digits.startsWith('4')) return 'VISA'
  return null
}

export interface ItemExpiry {
  /** The last valid day, YYYY-MM-DD. */
  expiresOn: string
  /** Calendar days from today to that day; negative once it has passed. */
  daysLeft: number
  noticeDays: number
  state: 'expired' | 'soon' | 'ok'
}

/** The expiry of a dated item, counted in calendar days on this device's clock. */
export function itemExpiry(entry: Pick<VaultEntry, 'kind' | 'fields'>, now: Date = new Date()): ItemExpiry | null {
  if (!isItemKind(entry.kind)) return null
  const purpose = ITEM_KIND_SPECS[entry.kind].expiry
  if (!purpose) return null
  // Cards count to the end of their month; every stored form is read the same way as the security screen.
  const day = readExpiryDay(purpose, itemFieldValue(entry, purpose))
  if (!day) return null
  const daysLeft = daysUntil(day, now)
  const chosen = Number(itemFieldValue(entry, 'expiry-notice-days'))
  const noticeDays = Number.isInteger(chosen) && chosen > 0 ? chosen : DEFAULT_EXPIRY_NOTICE_DAYS
  const expiresOn = formatCalendarDay(day)
  return { expiresOn, daysLeft, noticeDays, state: daysLeft < 0 ? 'expired' : daysLeft <= noticeDays ? 'soon' : 'ok' }
}

/**
 * The item with its notice set to start `days` before the expiry. Saved on its own like the icon,
 * so the notice field keeps its id and two devices merge it like any other field.
 */
export function withExpiryNotice(entry: VaultEntry, days: number): VaultEntry {
  if (!isItemKind(entry.kind) || !ITEM_KIND_SPECS[entry.kind].expiry) return entry
  const value = String(days)
  const existing = entry.fields.find(field => field.purpose === 'expiry-notice-days')
  if (existing) return { ...entry, fields: entry.fields.map(field => field === existing ? { ...field, value } : field) }
  return { ...entry, fields: [...entry.fields,
    { id: crypto.randomUUID(), label: NOTICE_LABEL, purpose: 'expiry-notice-days', value, sensitive: false, autofill: false }] }
}

export interface ExpiryRow extends ItemExpiry {
  space: SpaceKind
  id: string
  kind: ItemKind
  path: string
}

/** Expired and soon-to-expire items, the most urgent first. */
export function buildExpiryAudit(entries: readonly VaultEntry[], now: Date = new Date()): ExpiryRow[] {
  // The shared index holds folders and logins only; the items are added so a path ends in their own name.
  const index = indexBySpace(entries)
  for (const entry of entries) if (isItemKind(entry.kind)) index[entry.space].set(entry.id, entry)
  const rows: ExpiryRow[] = []
  for (const entry of entries) {
    const expiry = itemExpiry(entry, now)
    if (!expiry || expiry.state === 'ok' || !isItemKind(entry.kind)) continue
    rows.push({ ...expiry, space: entry.space, id: entry.id, kind: entry.kind, path: completePath(index, entry) })
  }
  return rows.sort((a, b) => a.daysLeft - b.daysLeft)
}

/** What the search box may match for an item: its kind and its visible values, never a hidden one. */
export function itemSearchText(entry: Pick<VaultEntry, 'kind' | 'fields'>): string {
  if (!isItemKind(entry.kind)) return ''
  const spec = ITEM_KIND_SPECS[entry.kind]
  return [spec.label, ...spec.fields.filter(field => !field.sensitive).map(field => itemFieldValue(entry, field.purpose))]
    .filter(Boolean).join(' ')
}

/** One safe line under the title in the list. Sensitive values never appear here. */
export function itemSummary(entry: Pick<VaultEntry, 'kind' | 'fields'>): string {
  if (entry.kind === 'card') {
    const number = digitsOf(itemFieldValue(entry, 'card-number'))
    const brand = cardBrand(number)
    return [brand ?? t('カード'), number.length >= 4 ? `•••• ${number.slice(-4)}` : ''].filter(Boolean).join(' ')
  }
  if (entry.kind === 'identity') {
    const expiry = itemFieldValue(entry, 'id-expiry')
    return [itemFieldValue(entry, 'id-type') || t('身分証・資格'), expiry ? t('有効期限 {expiry}', { expiry }) : ''].filter(Boolean).join(t('・'))
  }
  if (entry.kind === 'license') {
    const expiry = itemFieldValue(entry, 'license-expiry')
    return [itemFieldValue(entry, 'license-product') || t('ソフトのライセンス'), expiry ? t('期限 {expiry}', { expiry }) : ''].filter(Boolean).join(t('・'))
  }
  if (entry.kind === 'bank') return [itemFieldValue(entry, 'bank-name') || t('銀行口座'), itemFieldValue(entry, 'bank-branch')].filter(Boolean).join(t('・'))
  if (entry.kind === 'wifi') return itemFieldValue(entry, 'wifi-ssid') || 'Wi-Fi'
  if (entry.kind === 'server') {
    const host = itemFieldValue(entry, 'server-host')
    const port = itemFieldValue(entry, 'server-port')
    return [itemFieldValue(entry, 'server-type') || t('サーバー・データベース'), host ? `${host}${port ? `:${port}` : ''}` : ''].filter(Boolean).join(t('・'))
  }
  // The list shows registration with its own chip (EntryList), so the summary stays the name alone.
  if (entry.kind === 'env') return itemFieldValue(entry, 'env-name') || t('環境変数')
  if (entry.kind === 'passkey') return [itemFieldValue(entry, 'passkey-rp-id') || t('パスキー'), itemFieldValue(entry, 'passkey-username')].filter(Boolean).join(t('・'))
  return entry.kind === 'note' ? t('秘密のメモ') : ''
}
