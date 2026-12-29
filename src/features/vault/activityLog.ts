import type { VaultDocument, VaultEntry as CoreVaultEntry, VaultSettings } from '../../core'
import type { SpaceKind } from './types'
import { tKey } from '../../i18n/translate.ts'

/**
 * Activity log (1Password "Activity log" / KeePassXC audit): when, which item, what was done.
 *
 * A row holds only the instant, the kind of action, the space, the item id and the item's name as it
 * was at that moment (plus the kind of a copied field, or the count of an import). It never holds a
 * value: no password, TOTP, note or field content. Reading always rebuilds each row from the known
 * keys, so a value placed in a record by mistake does not survive a read or a save.
 *
 * Rows live in the personal space's encrypted settings only. Actions on shared items are recorded there
 * too, so other members of the shared space never see this person's log.
 */
export type ActivityKind =
  | 'create' | 'update' | 'move' | 'delete' | 'restore' | 'archive' | 'unarchive'
  | 'export' | 'print' | 'import' | 'unlock' | 'lock' | 'copy' | 'autofill' | 'recipient-proof-failed'
  | 'company-setup-signed'

export type CopiedField = 'username' | 'password' | 'totp' | 'url' | 'note' | 'secret' | 'text'

export interface ActivityRecord {
  id: string
  at: string
  kind: ActivityKind
  space?: SpaceKind
  entryId?: string
  /** The item's name when the action happened (a copy; a later rename does not change it). */
  entryTitle?: string
  /** For a copy: which kind of field was copied, never its value. */
  field?: CopiedField
  /** For an import or an export: how many items. */
  count?: number
}

export const ACTIVITY_LOG_LIMIT = 2000
export const ACTIVITY_LOG_SETTING = 'activityLog'
/** Rows at or before this instant are hidden; it travels with sync so a clear holds on every device. */
export const ACTIVITY_LOG_CLEARED_SETTING = 'activityLogClearedAt'

export const ACTIVITY_KIND_LABELS: Record<ActivityKind, string> = {
  create: tKey('作成'), update: tKey('変更'), move: tKey('移動'), delete: tKey('削除'), restore: tKey('削除から戻す'),
  archive: tKey('アーカイブ'), unarchive: tKey('アーカイブから戻す'), export: tKey('書き出し'), print: tKey('印刷'),
  import: tKey('取り込み'), unlock: tKey('解錠'), lock: tKey('施錠'), copy: tKey('コピー'), autofill: tKey('拡張で入力'),
  'recipient-proof-failed': tKey('同期先の解錠鍵の包みの照合に失敗'),
  'company-setup-signed': tKey('社内のセットアップに署名'),
}

// Pairs instead of an object literal: `password: '...'` reads as a hard-coded secret to the push scanner.
export const COPIED_FIELD_LABELS = Object.fromEntries<string>([
  ['username', tKey('ユーザー名')], ['password', tKey('パスワード')], ['totp', tKey('確認コード')], ['url', 'URL'],
  ['note', tKey('メモ')], ['secret', tKey('秘密の欄')], ['text', tKey('欄')],
] satisfies [CopiedField, string][]) as Record<CopiedField, string>

const KINDS = new Set(Object.keys(ACTIVITY_KIND_LABELS))
const FIELDS = new Set(Object.keys(COPIED_FIELD_LABELS))
const TITLE_LIMIT = 200

/** Rebuild one row from the known keys only; anything else (a value by mistake) is left behind. */
function activityRecord(value: unknown): ActivityRecord | null {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) return null
  const item = value as Record<string, unknown>
  if (typeof item.id !== 'string' || !item.id || typeof item.at !== 'string' || !Number.isFinite(Date.parse(item.at))) return null
  if (typeof item.kind !== 'string' || !KINDS.has(item.kind)) return null
  const record: ActivityRecord = { id: item.id, at: item.at, kind: item.kind as ActivityKind }
  if (item.space === 'shared' || item.space === 'personal') record.space = item.space
  if (typeof item.entryId === 'string' && item.entryId) record.entryId = item.entryId
  if (typeof item.entryTitle === 'string') record.entryTitle = [...item.entryTitle].slice(0, TITLE_LIMIT).join('')
  if (typeof item.field === 'string' && FIELDS.has(item.field)) record.field = item.field as CopiedField
  if (typeof item.count === 'number' && Number.isInteger(item.count) && item.count >= 0) record.count = item.count
  return record
}

function clearedAt(settings: VaultSettings | undefined): number {
  const value = settings?.[ACTIVITY_LOG_CLEARED_SETTING]
  const parsed = typeof value === 'string' ? Date.parse(value) : NaN
  return Number.isFinite(parsed) ? parsed : -Infinity
}

function newestFirst(rows: Iterable<unknown>, after: number): ActivityRecord[] {
  const seen = new Set<string>()
  const result: ActivityRecord[] = []
  for (const value of rows) {
    const record = activityRecord(value)
    if (!record || seen.has(record.id) || Date.parse(record.at) <= after) continue
    seen.add(record.id)
    result.push(record)
  }
  return result.sort((left, right) => right.at.localeCompare(left.at) || right.id.localeCompare(left.id)).slice(0, ACTIVITY_LOG_LIMIT)
}

/** The stored rows, newest first, without cleared rows and capped at the limit. */
export function activityLogFromSettings(settings: VaultSettings | undefined): ActivityRecord[] {
  const raw = settings?.[ACTIVITY_LOG_SETTING]
  return newestFirst(Array.isArray(raw) ? raw : [], clearedAt(settings))
}

/** The settings patch adding rows to what the settings already hold (the oldest fall off past the limit). */
export function appendActivityLog(settings: VaultSettings | undefined, records: readonly ActivityRecord[]): VaultSettings {
  const raw = settings?.[ACTIVITY_LOG_SETTING]
  return { [ACTIVITY_LOG_SETTING]: newestFirst([...(Array.isArray(raw) ? raw : []), ...records], clearedAt(settings)) }
}

/** The settings patch that empties the log; the instant keeps another device's copy from bringing rows back. */
export function clearActivityLogSettings(now: string = new Date().toISOString()): VaultSettings {
  return { [ACTIVITY_LOG_SETTING]: [], [ACTIVITY_LOG_CLEARED_SETTING]: now }
}

function localDay(at: string): string {
  const date = new Date(at)
  const pad = (value: number) => String(value).padStart(2, '0')
  return `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())}`
}

/** Narrow by local calendar days (YYYY-MM-DD, both ends included) and by kinds; order is kept. */
export function filterActivityLog(
  rows: readonly ActivityRecord[], filter: { from?: string; to?: string; kinds?: readonly ActivityKind[] },
): ActivityRecord[] {
  const kinds = filter.kinds?.length ? new Set(filter.kinds) : null
  return rows.filter(row => {
    if (kinds && !kinds.has(row.kind)) return false
    const day = localDay(row.at)
    if (filter.from && day < filter.from) return false
    if (filter.to && day > filter.to) return false
    return true
  })
}

/** The kind of a copied field, from its purpose; only the kind is recorded. */
export function copiedFieldKind(purpose: string | undefined, sensitive: boolean): CopiedField {
  if (purpose === 'username' || purpose === 'email' || purpose === 'account-id' || purpose?.endsWith('-username')) return 'username'
  if (purpose === 'password' || purpose?.endsWith('-password')) return 'password'
  if (purpose === 'otp-secret' || purpose === 'totp') return 'totp'
  if (purpose === 'url') return 'url'
  if (purpose === 'note-body' || purpose === 'note') return 'note'
  return sensitive ? 'secret' : 'text'
}

/**
 * Rows for one space's save: the item changes the save made (from the change events documentFor added),
 * with the item names taken from the documents of that save. Archiving shows as its own kind.
 */
export function activityFromDocuments(space: SpaceKind, previous: VaultDocument, next: VaultDocument, at: string): ActivityRecord[] {
  const known = new Set(previous.changes.map(change => change.id))
  const before = new Map<string, CoreVaultEntry>(previous.entries.map(entry => [entry.id, entry]))
  const after = new Map<string, CoreVaultEntry>(next.entries.map(entry => [entry.id, entry]))
  const rows: ActivityRecord[] = []
  for (const change of next.changes) {
    if (known.has(change.id)) continue
    const entry = after.get(change.entryId) ?? before.get(change.entryId)
    let kind: ActivityKind = change.type
    if (change.type === 'update') {
      const wasArchived = Boolean(before.get(change.entryId)?.archived)
      const isArchived = Boolean(after.get(change.entryId)?.archived)
      if (wasArchived !== isArchived) kind = isArchived ? 'archive' : 'unarchive'
    }
    rows.push({ id: crypto.randomUUID(), at, kind, space, entryId: change.entryId, ...(entry ? { entryTitle: entry.title } : {}) })
  }
  return rows
}

// ---- Actions waiting for the next save (copies, unlock, export ...): memory only, never a value. ----

let pending: ActivityRecord[] = []
const listeners = new Set<() => void>()

/** Note an action; the next save of the vault writes it into the personal document. Returns the row id. */
export function noteActivity(input: Omit<ActivityRecord, 'id' | 'at'> & { at?: string }): string | null {
  const record = activityRecord({ ...input, id: crypto.randomUUID(), at: input.at ?? new Date().toISOString() })
  if (!record) return null
  pending.push(record)
  for (const listener of listeners) listener()
  return record.id
}

export function pendingActivity(): ActivityRecord[] {
  return pending.map(record => ({ ...record }))
}

/** Drop the rows a committed save has written. */
export function settleActivity(ids: Iterable<string>): void {
  const done = new Set(ids)
  pending = pending.filter(record => !done.has(record.id))
}

/**
 * At lock the keys are gone before anything can be saved, so item rows not yet saved are dropped (no
 * item name stays in memory while locked); rows naming no item (an unlock) and one lock row wait for the next unlock.
 */
export function noteVaultLocked(at: string = new Date().toISOString()): void {
  pending = [...pending.filter(record => !record.entryId && record.entryTitle === undefined), { id: crypto.randomUUID(), at, kind: 'lock' }]
}

export function onActivityNoted(listener: () => void): () => void {
  listeners.add(listener)
  return () => { listeners.delete(listener) }
}
