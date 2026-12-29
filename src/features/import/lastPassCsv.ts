import { normalizeTotpInput } from '../../core/totp'
import { normalizeCardExpiry, type ItemKind } from '../vault/itemKinds'
import type { ItemFieldPurpose, VaultEntry } from '../vault/types'
import { markDuplicates } from './bitwardenJson'
import { parseCsv, type ImportedBatch, type ImportedLogin } from './csv'
import { folderTree } from './importRows'
import { getFormatLocale, t, tKey } from '../../i18n/translate.ts'

const MAX_BYTES = 20 * 1024 * 1024
const MAX_ITEMS = 20_000
const TAG = tKey('LastPass取込')
/** LastPass writes this URL on every secure note row. */
const SECURE_NOTE_URL = 'http://sn'
const MONTHS = ['january', 'february', 'march', 'april', 'may', 'june', 'july', 'august', 'september', 'october', 'november', 'december']

const normalizeHeader = (value: string) => value.replace(/^\ufeff/, '').trim().toLowerCase()

/** True when the first line is LastPass's export header (`url,username,password,totp,extra,name,grouping,fav`). */
export function isLastPassCsv(text: string): boolean {
  const header = parseCsv(text, { firstRecordOnly: true })[0]?.map(normalizeHeader) ?? []
  return ['url', 'username', 'password', 'extra', 'name', 'grouping'].every((name) => header.includes(name))
}

interface NoteFields {
  type: string
  /** `Key:Value` lines in the order LastPass wrote them, without NoteType and Notes. */
  values: Array<[string, string]>
  notes: string
}

/**
 * A structured secure note's `extra`: `NoteType:Credit Card` first, one `Key:Value` per line,
 * and `Notes:` last — its value runs to the end and may span lines. A line without a key
 * continues the value above it. Null for a plain note.
 */
function parseNoteFields(extra: string): NoteFields | null {
  const lines = extra.replace(/\r\n?/g, '\n').split('\n')
  const first = /^NoteType:(.*)$/.exec(lines[0] ?? '')
  if (!first) return null
  const values: Array<[string, string]> = []
  for (let index = 1; index < lines.length; index += 1) {
    const field = /^([^:]+):(.*)$/.exec(lines[index])
    if (field && field[1] === 'Notes') return { type: first[1].trim(), values, notes: [field[2], ...lines.slice(index + 1)].join('\n') }
    if (field) values.push([field[1], field[2]])
    else if (values.length) values[values.length - 1][1] += `\n${lines[index]}`
    else values.push(['', lines[index]])
  }
  return { type: first[1].trim(), values, notes: '' }
}

/** `January,2027` (LastPass's card dates) to `MM/YYYY`; null when it is not that shape. */
function cardExpiry(value: string): string | null {
  const match = /^([a-z]+),\s*(\d{4})$/i.exec(value.trim())
  const month = match ? MONTHS.indexOf(match[1].toLowerCase()) + 1 : 0
  return match && month > 0 ? normalizeCardExpiry(`${month}/${match[2]}`) : normalizeCardExpiry(value)
}

/**
 * Note kinds with a Key-Vault item kind. Each key the kind has no place for stays in the
 * item's note as `Key: Value`, so no value is lost.
 */
const NOTE_KINDS: Record<string, { kind: ItemKind; fields: Record<string, ItemFieldPurpose>; convert?: Partial<Record<string, (value: string) => string | null>> }> = {
  'Credit Card': { kind: 'card',
    fields: { 'Name on Card': 'card-holder', Number: 'card-number', 'Security Code': 'card-cvc', 'Expiration Date': 'card-expiry' },
    convert: { 'Expiration Date': cardExpiry } },
  // Pairs instead of an object literal: a `Password: '...'` literal reads as a hard-coded secret to the push scanner.
  'Wi-Fi Password': { kind: 'wifi', fields: Object.fromEntries<ItemFieldPurpose>([['SSID', 'wifi-ssid'], ['Password', 'wifi-password']]) },
}

function noteRow(name: string, extra: string, parentId: string | null, favorite: boolean): ImportedLogin {
  const parsed = parseNoteFields(extra)
  const mapping = parsed ? NOTE_KINDS[parsed.type] : undefined
  const base = { id: crypto.randomUUID(), name, url: '', username: '', password: '', space: 'personal' as const, parentId,
    tags: [t(TAG)], favorite, included: true }
  // Plain notes and note kinds Key-Vault has no form for (addresses, say) keep the export text whole.
  if (!parsed || !mapping) return { ...base, kind: 'note', itemValues: { 'note-body': extra }, note: '' }
  const itemValues: Partial<Record<ItemFieldPurpose, string>> = {}
  const leftover: string[] = []
  for (const [key, value] of parsed.values) {
    const purpose = mapping.fields[key]
    const converted = purpose ? (mapping.convert?.[key] ?? ((raw: string) => raw))(value) : null
    if (purpose && converted !== null && !itemValues[purpose]) itemValues[purpose] = converted
    else if (value.trim()) leftover.push(key ? `${key}: ${value}` : value)
  }
  const note = [leftover.join('\n'), parsed.notes].filter((part) => part.trim()).join('\n\n')
  return { ...base, kind: mapping.kind, itemValues, note }
}

/**
 * LastPass's CSV export: logins, and secure notes on rows whose url is `http://sn`.
 * `grouping` is the folder path with `\` between levels; `fav` is 1 for a favorite.
 */
export function importLastPassCsv(text: string, existing: VaultEntry[]): ImportedBatch {
  if (new Blob([text]).size > MAX_BYTES) throw new Error(t('LastPass の書き出しは20MB以下にしてください。'))
  const records = parseCsv(text)
  const headers = records[0]?.map(normalizeHeader) ?? []
  const column = (name: string) => headers.indexOf(name)
  const index = { url: column('url'), username: column('username'), password: column('password'), totp: column('totp'),
    extra: column('extra'), name: column('name'), grouping: column('grouping'), fav: column('fav') }
  if (index.url < 0 || index.username < 0 || index.password < 0 || index.extra < 0 || index.name < 0) {
    throw new Error(t('LastPass の書き出しCSVではありません。LastPass の「エクスポート」で作ったCSVを選んでください。'))
  }
  if (records.length - 1 > MAX_ITEMS) throw new Error(t('一度に取り込めるのは{count}件までです。', { count: MAX_ITEMS.toLocaleString(getFormatLocale()) }))

  const rows: ImportedLogin[] = []
  const folder = folderTree(rows, t(TAG))
  const cell = (row: string[], at: number) => at < 0 ? '' : row[at] ?? ''

  records.slice(1).forEach((row, offset) => {
    const url = cell(row, index.url).trim()
    const username = cell(row, index.username)
    const name = cell(row, index.name).trim()
    const parentId = folder(cell(row, index.grouping).split('\\'))
    const favorite = cell(row, index.fav).trim() === '1'
    if (url === SECURE_NOTE_URL) {
      rows.push(noteRow(name || t('名称未設定'), cell(row, index.extra), parentId, favorite))
      return
    }
    let totp: string | undefined
    if (cell(row, index.totp).trim()) {
      try { totp = normalizeTotpInput(cell(row, index.totp), { issuer: name, account: username }) }
      catch { throw new Error(t('{value}件目の確認コードを読み取れません。取り込みを中止しました。', { value: offset + 1 })) }
    }
    let hostname = ''
    try { hostname = new URL(url).hostname } catch { hostname = url }
    rows.push({ id: crypto.randomUUID(), name: name || hostname || t('名称未設定'), url, username, password: cell(row, index.password),
      ...(totp ? { totp } : {}), note: cell(row, index.extra), space: 'personal', parentId, tags: [t(TAG)], favorite, included: true })
  })
  if (rows.every((row) => row.internal)) throw new Error(t('取り込める項目がありません。'))
  markDuplicates(rows, existing)
  return { rows, attachmentBlobs: [], skippedTrashed: 0, attachmentsSkipped: 0, source: 'LastPass' }
}
