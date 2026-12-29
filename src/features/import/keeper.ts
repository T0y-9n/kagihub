import type { CredentialField, VaultEntry } from '../vault/types'
import { markDuplicates } from './bitwardenJson'
import { normalizeHeader, parseCsv, type ImportedBatch, type ImportedLogin } from './csv'
import { asArray, asRecord, asText, extraField, folderTree, kindRow, loginRow, readTotp } from './importRows'
import { getFormatLocale, t, tKey } from '../../i18n/translate.ts'

// Keeper's export, as documented by Keeper:
//   CSV  https://docs.keeper.io/en/user-guides/export-and-reports/vault-export
//        https://docs.keeper.io/en/user-guides/import-records-1/import-a-.csv-file
//        Folder,Title,Login,Password,Website Address,Notes,Shared Folder, then custom field name/value pairs.
//        The header row is optional, subfolders are split by "\", a shared folder may carry "#edit#reshare",
//        and TOTP is the custom field "$oneTimeCode".
//   JSON https://docs.keeper.io/user-guides/import-records-1/import-json.md
//        { records: [{ title, login, password, login_url, notes, custom_fields, folders: [{ folder | shared_folder }] }], shared_folders }

const TAG = tKey('Keeper取込')
const MAX_ITEMS = 20_000
/** Field types whose values Keeper shows in the open. Any other field, or one without a type, is kept hidden. */
const PLAIN_FIELD = /^\$(?:text|multiline|url|email|phone|name|address|date|birthDate|expirationDate|host|login)(?::|$)/i

interface KeeperRecord {
  title: string; login: string; password: string; url: string; notes: string
  custom: Array<[string, string]>; folders: string[]
}

/** True when the CSV's first row is Keeper's header row. */
export function isKeeperHeader(headers: readonly string[]): boolean {
  const names = headers.map(normalizeHeader)
  return names[0] === 'folder' && names[1] === 'title' && names[2] === 'login' && names[4] === 'websiteaddress'
}

function folderPath(value: string): string[] {
  // A shared folder may carry its permissions after "#" ("Social Media#edit#reshare").
  return value.split('#')[0].split('\\').map((name) => name.trim()).filter(Boolean)
}

function toBatch(records: KeeperRecord[], existing: VaultEntry[]): ImportedBatch {
  if (records.length > MAX_ITEMS) throw new Error(t('一度に取り込めるのは{count}件までです。', { count: MAX_ITEMS.toLocaleString(getFormatLocale()) }))
  const rows: ImportedLogin[] = []
  const folder = folderTree(rows, t(TAG))
  for (const record of records) {
    const parentId = folder(folderPath(record.folders.find(Boolean) ?? ''))
    let totp = ''
    const fields: CredentialField[] = []
    for (const [label, value] of record.custom) {
      if (label === '$oneTimeCode' && !totp) totp = value
      else if (label === '$type') fields.push(...extraField(t('Keeperの種類'), value))
      else fields.push(...extraField(label, value, !PLAIN_FIELD.test(label)))
    }
    // A record kept in more than one folder is saved once, in its first folder; the others are written on it.
    fields.push(...extraField(t('Keeperのほかのフォルダー'), record.folders.slice(1).filter(Boolean).join('\n')))
    if (record.login.trim() || record.password || record.url.trim() || totp.trim()) {
      rows.push(loginRow(t(TAG), { name: record.title, urls: [record.url], username: record.login, password: record.password,
        totp: readTotp(totp, record.title, record.login), note: record.notes, parentId, extraFields: fields }))
    } else {
      rows.push(kindRow(t(TAG), 'note', record.title, { 'note-body': record.notes }, '', parentId, fields))
    }
  }
  if (rows.every((row) => row.internal)) throw new Error(t('取り込める項目がありません。'))
  markDuplicates(rows, existing)
  return { rows, attachmentBlobs: [], skippedTrashed: 0, attachmentsSkipped: 0, source: 'Keeper' }
}

export function importKeeperCsv(text: string, existing: VaultEntry[]): ImportedBatch {
  if (new Blob([text]).size > 5 * 1024 * 1024) throw new Error(t('CSVは5MB以下にしてください。'))
  const table = parseCsv(text)
  const body = table.length && isKeeperHeader(table[0]) ? table.slice(1) : table
  if (body.some((cells) => cells.length < 6)) throw new Error(t('KeeperのCSVではありません。Folder・Title・Login・Password・Website Address・Notesの順の列が要ります。'))
  return toBatch(body.map((cells) => {
    const custom: Array<[string, string]> = []
    for (let index = 7; index < cells.length; index += 2) {
      const label = cells[index]?.trim() ?? ''
      const value = cells[index + 1] ?? ''
      if (label || value.trim()) custom.push([label || t('項目'), value])
    }
    return { folders: [cells[0] ?? '', cells[6] ?? ''].filter((value) => value.trim()), title: cells[1] ?? '', login: cells[2] ?? '',
      password: cells[3] ?? '', url: cells[4] ?? '', notes: cells[5] ?? '', custom }
  }), existing)
}

/** True when the parsed JSON looks like Keeper's export. */
export function isKeeperJson(root: Record<string, unknown>): boolean {
  return Array.isArray(root.records)
}

export function importKeeperJson(root: Record<string, unknown>, existing: VaultEntry[]): ImportedBatch {
  return toBatch(asArray(root.records).map((raw) => {
    const record = asRecord(raw)
    const custom = Object.entries(asRecord(record.custom_fields)).map(([label, value]): [string, string] =>
      [label, typeof value === 'object' && value !== null ? JSON.stringify(value) : asText(value)])
    if (asText(record.$type).trim()) custom.push(['$type', asText(record.$type)])
    const folders = asArray(record.folders).map((entry) => {
      const placement = asRecord(entry)
      return asText(placement.folder) || asText(placement.shared_folder)
    })
    return { title: asText(record.title), login: asText(record.login), password: asText(record.password), url: asText(record.login_url),
      notes: asText(record.notes), custom, folders }
  }), existing)
}
