import { normalizeTotpInput } from '../../core/totp'
import type { AttachmentBlob } from '../vault/attachments'
import type { ItemKind } from '../vault/itemKinds'
import { normalizeSignInWith } from '../vault/signInWith'
import type { CredentialField, EntryAttachment, EntryDraft, EntryKind, ItemFieldPurpose, SignInWith, SpaceKind, VaultEntry } from '../vault/types'
import type { UrlRule } from '../../core/types'
import { markDuplicates } from './bitwardenJson'
import { t } from '../../i18n/translate.ts'

export interface ImportedLogin {
  id: string
  /** Absent = a login. Notes, cards and identities carry their values in `itemValues`. */
  kind?: ItemKind | 'group'
  itemValues?: Partial<Record<ItemFieldPurpose, string>>
  /** Item values the kind has no place for (an identity's address, say), kept as plain fields. */
  extraFields?: CredentialField[]
  signInWith?: SignInWith
  name: string
  url: string
  username: string
  password: string
  totp?: string
  note: string
  space: SpaceKind
  parentId: string | null
  urlRules?: UrlRule[]
  attachments?: EntryAttachment[]
  tags?: string[]
  favorite?: boolean
  /** Bitwarden's `reprompt` (1 = Master password re-prompt): ask again before the values are shown or filled. */
  reprompt?: boolean
  /** Folder rows needed by imported items are saved but are not shown as selectable items. */
  internal?: boolean
  duplicate?: 'vault' | 'csv'
  included: boolean
}

export interface ImportedBatch {
  rows: ImportedLogin[]
  attachmentBlobs: AttachmentBlob[]
  skippedTrashed: number
  attachmentsSkipped: number
  source: 'CSV' | 'CXF' | '1Password' | 'Bitwarden' | 'NordPass' | 'Proton Pass' | 'Keeper' | 'Dashlane' | 'LastPass'
  /** Files inside the export that were not read (their layout is not documented); shown to the user, never silently dropped. */
  skippedFiles?: string[]
  /** CXF credential dictionaries not implemented by this build. */
  unsupportedCredentials?: number
  /** Items of a type this build does not know, and passkeys it cannot take over from this format. */
  skippedItems?: number
  skippedPasskeys?: number
}

export function normalizeHeader(value: string): string {
  return value.replace(/^\ufeff/, '').trim().toLowerCase().replace(/[ _-]/g, '')
}

export interface ParseCsvOptions {
  /** Treat `\"` inside quotes as `"` (used by KeePass 1.x exports). Default false (RFC 4180 has only `""`). */
  backslashQuote?: boolean
  firstRecordOnly?: boolean
}

/** RFC 4180-style parser supporting quoted commas, escaped quotes and newlines. */
export function parseCsv(text: string, options: ParseCsvOptions = {}): string[][] {
  const rows: string[][] = []
  let row: string[] = []
  let value = ''
  let quoted = false
  for (let index = 0; index < text.length; index += 1) {
    const character = text[index]
    if (quoted) {
      if (character === '"' && text[index + 1] === '"') { value += '"'; index += 1 }
      else if (character === '"') quoted = false
      else if (options.backslashQuote && character === '\\' && text[index + 1] === '"') { value += '"'; index += 1 }
      else value += character
    } else if (character === '"') quoted = true
    else if (character === ',') { row.push(value); value = '' }
    else if (character === '\n' || character === '\r') {
      if (character === '\r' && text[index + 1] === '\n') index += 1
      row.push(value); value = ''
      if (row.some((cell) => cell.length > 0)) {
        rows.push(row)
        if (options.firstRecordOnly) return rows
      }
      row = []
    } else value += character
  }
  row.push(value)
  if (row.some((cell) => cell.length > 0)) rows.push(row)
  if (quoted) throw new Error(t('引用符が閉じられていないCSVです。'))
  return rows
}

export interface BrowserCsvOptions {
  /** Keep every column this importer does not read as a plain field on the item (Dashlane's credentials file). */
  keepOtherColumns?: boolean
}

export function importBrowserCsv(text: string, existing: VaultEntry[], options: BrowserCsvOptions = {}): ImportedLogin[] {
  if (new Blob([text]).size > 5 * 1024 * 1024) throw new Error(t('CSVは5MB以下にしてください。'))
  const rows = parseCsv(text)
  if (rows.length < 2) throw new Error(t('取り込めるログイン情報がありません。'))
  if (rows.length > 10_001) throw new Error(t('一度に取り込めるのは10,000件までです。'))
  const headers = rows[0].map(normalizeHeader)
  const find = (...names: string[]) => headers.findIndex((header) => names.includes(header))
  const nameIndex = find('name', 'title', 'hostname')
  // Bitwarden writes login_uri / login_username / login_password / login_totp;
  // 1Password names its columns Website and One-time password.
  const urlIndex = find('url', 'origin', 'loginuri', 'website')
  const usernameIndex = find('username', 'user', 'loginusername')
  const passwordIndex = find('password', 'pass', 'loginpassword')
  // Dashlane's credentials file names its column otpSecret.
  const otpIndex = find('otpauth', 'totp', 'logintotp', 'onetimepassword', 'otpsecret')
  const noteIndex = find('note', 'notes', 'httprealm')
  const signInWithIndex = find('signinwith')
  const signInAccountIndex = find('signinaccount')
  // Bitwarden mixes secure notes into the same file and marks each row in its type column.
  const typeIndex = find('type')
  // Bitwarden's Master password re-prompt: 1 marks the item, 0 or empty leaves it plain.
  const repromptIndex = find('reprompt')
  const reprompt = (row: string[]) => repromptIndex >= 0 && row[repromptIndex]?.trim() === '1' ? { reprompt: true } : {}
  if (urlIndex < 0 || usernameIndex < 0 || passwordIndex < 0) {
    throw new Error(t('URL・ユーザー名・パスワード列を判別できません。対応する書き出しCSVを選んでください。Keeper の CSV に見出しがないときは「Keeper の CSV を選ぶ」から開いてください。'))
  }
  const readColumns = new Set([nameIndex, urlIndex, usernameIndex, passwordIndex, otpIndex, noteIndex, signInWithIndex, signInAccountIndex, typeIndex, repromptIndex])
  const otherColumns = options.keepOtherColumns
    ? rows[0].map((label, index) => ({ label: label.replace(/^\ufeff/, '').trim(), index })).filter(({ label, index }) => label && !readColumns.has(index))
    : []
  const rowType = (row: string[]) => typeIndex < 0 ? 'login' : row[typeIndex]?.trim().toLowerCase() ?? ''
  const numbered = rows.slice(1).map((row, index) => ({ row, line: index + 2 }))
  const loginRows = numbered.filter(({ row }) => rowType(row) === 'login')
  // Bitwarden's CSV holds logins and secure notes only (cards and identities are in its JSON export).
  const noteRows = numbered.filter(({ row }) => rowType(row) === 'note')
  if (loginRows.length === 0 && noteRows.length === 0) throw new Error(t('取り込めるログイン情報がありません。'))
  const logins = loginRows.map(({ row, line }): ImportedLogin => {
    const url = row[urlIndex]?.trim() ?? ''
    const username = row[usernameIndex]?.trim() ?? ''
    let hostname = ''
    try { hostname = new URL(url).hostname }
    catch { hostname = url || t('名称未設定') }
    let totp: string | undefined
    if (otpIndex >= 0 && row[otpIndex]?.trim()) {
      try { totp = normalizeTotpInput(row[otpIndex], { issuer: row[nameIndex], account: username }) }
      catch { throw new Error(t('{line}行目の確認コードを読み取れません。取り込みを中止しました。', { line })) }
    }
    const signInWith = signInWithIndex < 0 ? undefined : normalizeSignInWith({
      provider: row[signInWithIndex]?.trim(), accountLabel: signInAccountIndex < 0 ? undefined : row[signInAccountIndex]?.trim(),
    })
    return {
      id: crypto.randomUUID(), name: row[nameIndex]?.trim() || hostname, url, username, ...(totp ? { totp } : {}),
      password: row[passwordIndex] ?? '', note: noteIndex >= 0 ? row[noteIndex] ?? '' : '',
      space: 'personal', parentId: null, included: true, ...(signInWith ? { signInWith } : {}), ...reprompt(row),
      ...(otherColumns.length ? { extraFields: otherColumns.flatMap(({ label, index }): CredentialField[] => row[index]?.trim()
        ? [{ id: crypto.randomUUID(), label, purpose: 'text', value: row[index], sensitive: false, autofill: false }] : []) } : {}),
    }
  })
  markDuplicates(logins, existing, { matchWithoutUrl: true })
  const notes = noteRows.map(({ row }) => ({
    ...itemRow('note', row[nameIndex]?.trim() || t('名称未設定'), { 'note-body': noteIndex >= 0 ? row[noteIndex] ?? '' : '' }), ...reprompt(row) }))
  return [...logins, ...notes]
}

function itemRow(kind: ItemKind, name: string, itemValues: ImportedLogin['itemValues'], note = '', extraFields: CredentialField[] = []): ImportedLogin {
  return { id: crypto.randomUUID(), kind, itemValues, ...(extraFields.length ? { extraFields } : {}), name, url: '', username: '',
    password: '', note, space: 'personal', parentId: null, included: true }
}

/**
 * The rows to save: every chosen item plus each imported folder above it. A nested folder
 * (LastPass `Work\Infra`) needs its whole chain, or the inner folder would point at a parent
 * that was never saved.
 */
export function selectedImportRows(rows: ImportedLogin[]): ImportedLogin[] {
  const folders = new Map(rows.filter((row) => row.internal).map((row) => [row.id, row]))
  const required = new Set<string>()
  for (const row of rows) {
    if (row.internal || !row.included) continue
    let parentId = row.parentId
    while (parentId && folders.has(parentId) && !required.has(parentId)) {
      required.add(parentId)
      parentId = folders.get(parentId)!.parentId
    }
  }
  return rows.filter((row) => row.internal ? required.has(row.id) : row.included)
}

/** The draft one imported row becomes; the same path the editor saves through. */
export function importedRowToDraft(row: ImportedLogin): EntryDraft {
  const common = { id: row.id, title: row.name, description: row.note, environment: 'other' as const, ownerLabel: '',
    tags: (row.tags ?? [t('ブラウザ取込')]).join(','), favorite: row.favorite ?? false, parentId: row.parentId, space: row.space,
    ...(row.attachments?.length ? { attachments: row.attachments } : {}), ...(row.reprompt ? { reprompt: true } : {}) }
  if (row.kind) return { ...common, kind: row.kind as EntryKind, url: '', username: '', password: '', itemValues: row.itemValues ?? {},
    additionalFields: row.extraFields ?? [] }
  return { ...common, kind: 'login', url: row.url, username: row.username, password: row.password, totp: row.totp, signInWith: row.signInWith,
    ...(row.urlRules ? { urlRules: row.urlRules } : {}), additionalFields: row.extraFields ?? [] }
}
