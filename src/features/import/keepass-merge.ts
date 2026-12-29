import { sha256Hex, utf8 } from '../../core/encoding'
import type { CredentialField, SpaceKind, VaultEntry } from '../vault/types'
import type { KeePassCustomField, KeePassDocument, KeePassEntry, KeePassGroup } from './keepass'
import { t, tKey } from '../../i18n/translate.ts'

/**
 * Merge several branched KeePass exports (XML 2.x), matched by UUID, into one KeePassDocument.
 *
 * Branched copies keep the KeePass UUID of each entry, so entries are matched by UUID and never by path or
 * title.
 * Merge and note candidates are only listed as proposals; nothing is moved without the person's choice.
 *
 * Rules:
 * - Among candidates with the same UUID the newer LastModificationTime wins (on a tie, the later file is
 *   newer).
 * - Title / UserName / Password / URL come from the winner. If a loser differs, a line naming the merge date,
 *   the source and the differing field names is appended to the notes (no values).
 * - Both Notes are kept: winner's notes, then an "Older version (<source> YYYY-MM-DD)" header, then the
 *   loser's notes (omitted only when the winner's notes contain them entirely).
 * - Tags / extra URLs (KP2A_URL_*) / custom fields / otp / Expires are unioned (for custom fields with the
 *   same Key and value one is kept; if the values differ, the loser's is added as "Key (older version
 *   source)").
 * - The whole losing entry is kept in previousVersions and written to <History> on XML export
 *   (KeePass's native history).
 * - RecycleBin is excluded by default.
 * Secret values never leave this module (no sync, broker, AI, logs or reports).
 */

export interface MergeSource {
  /** Source name for display (e.g. `iphone`). */
  name: string
  document: KeePassDocument
}

export interface MergeOptions {
  includeRecycleBin?: boolean
  /** Merge date written in the annotation (YYYY-MM-DD). Defaults to today. */
  mergeDate?: string
}

export type MergeField = 'title' | 'username' | 'password' | 'url' | 'extraUrls' | 'notes' | 'otp' | 'tags' | 'custom' | 'expires' | 'groupPath'

export const MERGE_FIELD_LABEL: Record<MergeField, string> = {
  title: 'Title', username: 'UserName', password: 'Password', url: 'URL', extraUrls: 'KP2A_URL', notes: 'Notes', otp: 'otp', tags: 'Tags', custom: tKey('追加項目'), expires: 'Expires', groupPath: tKey('グループ'),
}

export interface MergeLoser { sourceName: string; modified?: string; diffFields: MergeField[] }

export interface MergedEntry extends KeePassEntry {
  /** The source that was adopted. */
  sourceName: string
  /**
 * 'single' = in one file only / 'identical' = in several, no difference / 'updated' = differs, newer
 * adopted.
 */
  status: 'single' | 'identical' | 'updated'
  losers: MergeLoser[]
  /** Losing entries (put into History on XML export). */
  previousVersions: KeePassEntry[]
}

export interface UnifyCandidate {
  reason: 'title' | 'host'
  /** Normalized Title or URL host. */
  key: string
  members: Array<{ uuid: string; fullPath: string; sourceName: string }>
}

export interface NotesCandidate {
  id: string
  parentUuid: string
  parentPath: string
  label: string
  /** Name of the child entry to create: `parent title / label`. */
  title: string
  /** Detected value. Not shown in the UI; put into a field only on approval. */
  value: string
  sensitive: boolean
  purpose: CredentialField['purpose']
}

export interface MergeSummary {
  files: Array<{ name: string; entries: number; recycleBin: number; groups: number }>
  /** Number of entries after merging (adopted count). */
  adopted: number
  identical: number
  /** Number that differed, where the more recently modified one was adopted. */
  updated: number
  /** Number added because they exist in only one file. */
  added: number
  /** Adopted count broken down by source. */
  bySource: Record<string, number>
  unifyCandidates: number
  notesCandidates: number
  excludedRecycleBin: number
}

export interface MergeResult {
  document: KeePassDocument
  entries: MergedEntry[]
  unifyCandidates: UnifyCandidate[]
  notesCandidates: NotesCandidate[]
  summary: MergeSummary
}

const lower = (value: string) => value.trim().toLowerCase()
const pathKey = (parts: string[]) => parts.map(lower).join('\u0000')
const fullPathOf = (entry: KeePassEntry) => [...entry.groupPath, entry.title || t('(無題)')].join(' / ')

export function urlHost(url: string): string {
  try { return new URL(url).host.toLowerCase() } catch { return '' }
}

const customKey = (fields: KeePassCustomField[]) => fields.map((field) => `${field.key}\u0000${field.value}\u0000${field.protected ? 1 : 0}`).sort().join('')

/** List the fields that differ between two candidates. */
export function diffEntries(a: KeePassEntry, b: KeePassEntry): MergeField[] {
  const diffs: MergeField[] = []
  if (a.title !== b.title) diffs.push('title')
  if (a.username !== b.username) diffs.push('username')
  if (a.password !== b.password) diffs.push('password')
  if (a.url !== b.url) diffs.push('url')
  if ([...a.extraUrls].sort().join('\n') !== [...b.extraUrls].sort().join('\n')) diffs.push('extraUrls')
  if (a.notes !== b.notes) diffs.push('notes')
  if (a.otp !== b.otp) diffs.push('otp')
  if ([...a.tags].sort().join(',') !== [...b.tags].sort().join(',')) diffs.push('tags')
  if (customKey(a.custom) !== customKey(b.custom)) diffs.push('custom')
  if ((a.expires ?? '') !== (b.expires ?? '')) diffs.push('expires')
  if (pathKey(a.groupPath) !== pathKey(b.groupPath)) diffs.push('groupPath')
  return diffs
}

interface Candidate { entry: KeePassEntry; sourceIndex: number; sourceName: string }

/**
 * The identity of an entry across the merged files. Real KeePass UUIDs are shared by branched copies. Row numbers
 * (CSV, or XML without UUIDs) repeat in every file, so they get a UUID of their own per file.
 */
function mergeUuid(sourceIndex: number, uuid: string): string {
  return /^(?:entry|csv)-\d+$/.test(uuid) ? derivedUuid(['#entry', String(sourceIndex), uuid]) : uuid
}

/** Newest first (modified descending; on a tie the later file wins). */
function sortNewestFirst(candidates: Candidate[]): Candidate[] {
  return [...candidates].sort((x, y) => {
    const mx = x.entry.modified ?? '', my = y.entry.modified ?? ''
    if (mx !== my) return mx < my ? 1 : -1
    return y.sourceIndex - x.sourceIndex
  })
}

const stamp = (name: string, modified?: string) => `${name}${modified ? ` ${modified.slice(0, 10)}` : ''}`

/** Fold the losers into the winner. */
function foldLosers(winner: Candidate, losers: Candidate[], mergeDate: string): MergedEntry {
  const entry: MergedEntry = {
    ...winner.entry, extraUrls: [...winner.entry.extraUrls], tags: [...winner.entry.tags], custom: winner.entry.custom.map((field) => ({ ...field })),
    sourceName: winner.sourceName, status: losers.length === 0 ? 'single' : 'identical', losers: [], previousVersions: [],
  }
  const notesAppendix: string[] = []
  const diffNotes: string[] = []
  for (const loser of losers) {
    const diffFields = diffEntries(winner.entry, loser.entry)
    entry.previousVersions.push(loser.entry)
    entry.losers.push({ sourceName: loser.sourceName, modified: loser.entry.modified, diffFields })
    if (diffFields.length === 0) continue
    entry.status = 'updated'
    // Notes: keep both (new, then old). A loser's notes are omitted only when the notes so far (winner plus
    // older versions already appended) contain them entirely, so no text is lost.
    if (diffFields.includes('notes') && loser.entry.notes.trim() && ![winner.entry.notes, ...notesAppendix].some((text) => text.includes(loser.entry.notes.trim()))) {
      notesAppendix.push(t('--- 旧版 ({value}) ---\n{notes}', { value: stamp(loser.sourceName, loser.entry.modified), notes: loser.entry.notes }))
    }
    // Unioned fields
    entry.extraUrls = [...new Set([...entry.extraUrls, ...loser.entry.extraUrls])]
    entry.tags = [...new Set([...entry.tags, ...loser.entry.tags])]
    for (const field of loser.entry.custom) {
      const held = entry.custom.find((item) => item.key === field.key)
      if (!held) entry.custom.push({ ...field })
      else if (held.value !== field.value && !entry.custom.some((item) => item.key === t('{key} (旧版 {sourceName})', { key: field.key, sourceName: loser.sourceName }))) entry.custom.push({ key: t('{key} (旧版 {sourceName})', { key: field.key, sourceName: loser.sourceName }), value: field.value, protected: held.protected || field.protected })
    }
    if (!entry.otp && loser.entry.otp) { entry.otp = loser.entry.otp; delete entry.otpError }
    if (!entry.expires && loser.entry.expires) entry.expires = loser.entry.expires
    // Difference note without values (notes differences are left out since their text is already appended)
    const noted = diffFields.filter((field) => field !== 'notes' && field !== 'extraUrls' && field !== 'tags' && field !== 'custom' && field !== 'expires')
    if (noted.length > 0) diffNotes.push(t('【統合 {mergeDate} / {sourceName}版との差分: {value}】', { mergeDate, sourceName: loser.sourceName, value: noted.map((field) => t(MERGE_FIELD_LABEL[field])).join(t('・')) }))
  }
  const tail = [...notesAppendix, ...diffNotes]
  if (tail.length > 0) entry.notes = `${entry.notes}${entry.notes.trim() ? '\n\n' : ''}${tail.join('\n')}`
  return entry
}

const TITLE_STRIP = /[\s　\-_–—‐·・.,:：;'"「」『』()（）[\]【】/／]+/g
/** Normalize a Title: lowercase, full-width alphanumerics to half-width, strip spaces and symbols. */
export function normalizeTitle(title: string): string {
  return title.replace(/[Ａ-Ｚａ-ｚ０-９]/g, (character) => String.fromCharCode(character.charCodeAt(0) - 0xfee0)).toLowerCase().replace(TITLE_STRIP, '')
}

/**
 * List candidates where the same service (same normalized Title or URL host) is spread over different
 * groups. Nothing is moved automatically.
 */
export function findUnifyCandidates(entries: MergedEntry[]): UnifyCandidate[] {
  const byTitle = new Map<string, MergedEntry[]>()
  const byHost = new Map<string, MergedEntry[]>()
  for (const entry of entries) {
    const title = normalizeTitle(entry.title)
    if (title) byTitle.set(title, [...(byTitle.get(title) ?? []), entry])
    const hosts = new Set([entry.url, ...entry.extraUrls].map(urlHost).filter((host) => host && !/^(localhost|127\.0\.0\.1)$/.test(host)))
    for (const host of hosts) byHost.set(host, [...(byHost.get(host) ?? []), entry])
  }
  const candidates: UnifyCandidate[] = []
  const seen = new Set<string>()
  const push = (reason: UnifyCandidate['reason'], key: string, members: MergedEntry[]) => {
    const paths = new Set(members.map((entry) => pathKey(entry.groupPath)))
    if (members.length < 2 || paths.size < 2) return
    const signature = members.map((entry) => entry.uuid).sort().join(',')
    if (seen.has(signature)) return
    seen.add(signature)
    candidates.push({ reason, key, members: members.map((entry) => ({ uuid: entry.uuid, fullPath: fullPathOf(entry), sourceName: entry.sourceName })) })
  }
  for (const [key, members] of byTitle) push('title', key, members)
  for (const [key, members] of byHost) push('host', key, members)
  return candidates
}

const SENSITIVE_LABEL = /pw|pass|パス|暗証|pin|秘密|secret|token|トークン|api|key|鍵|復旧|リカバリ|recovery|backup|バックアップ|コード|code/i
const USER_LABEL = /^(id|ユーザー?(id|名)?|ログイン(id|名)?|アカウント|会員(番号|id)|user(name)?|login|account)$/i
const MAIL_LABEL = /メール|mail|e-mail/i
const LABEL_WORDS = /(id|ユーザ|ログイン|アカウント|会員|pw|パスワード|パス|暗証|pin|コード|code|復旧|リカバリ|recovery|秘密|secret|api|トークン|token|メール|mail|key|鍵|番号|user|login|account|pass|backup|バックアップ)/i

/**
 * Detect "label: value" lines in notes and make child entry candidates (`parent title / label`).
 * The original notes are not changed.
 * A label is 1 to 24 characters containing a Japanese or English keyword (ID, user, login, account, PW,
 * password, PIN, code, recovery, secret question, API, token, mail, etc.); a value is 1 to 200 characters.
 */
export function findNotesCandidates(entries: KeePassEntry[]): NotesCandidate[] {
  const candidates: NotesCandidate[] = []
  for (const entry of entries) {
    if (!entry.notes.trim()) continue
    const seen = new Set<string>()
    for (const rawLine of entry.notes.split(/\r?\n/)) {
      if (/^(---|【統合)/.test(rawLine.trim())) continue
      const match = /^\s*[•・\-*■□●○◆◇▪]?\s*([^:：=＝\n]{1,24}?)\s*[:：=＝]\s*(.{1,200}?)\s*$/.exec(rawLine)
      if (!match) continue
      const label = match[1].trim(), value = match[2].trim()
      if (!LABEL_WORDS.test(label) || /[@/\\]/.test(label) || !value || /^https?:\/\//i.test(value) && !MAIL_LABEL.test(label) && !/url/i.test(label)) continue
      const dedupe = `${label.toLowerCase()}\u0000${value}`
      if (seen.has(dedupe)) continue
      seen.add(dedupe)
      const sensitive = SENSITIVE_LABEL.test(label)
      const purpose: CredentialField['purpose'] = sensitive ? 'password' : MAIL_LABEL.test(label) ? 'email' : USER_LABEL.test(label) ? 'username' : 'text'
      candidates.push({ id: `notes-${entry.uuid}-${candidates.length + 1}`, parentUuid: entry.uuid, parentPath: fullPathOf(entry), label, title: `${entry.title || t('(無題)')} / ${label}`, value, sensitive, purpose })
    }
  }
  return candidates
}

/** Match several files by UUID and merge them. */
export function mergeKeePassDocuments(sources: MergeSource[], options: MergeOptions = {}): MergeResult {
  if (sources.length === 0) throw new Error(t('統合するファイルがありません。'))
  const includeRecycleBin = options.includeRecycleBin ?? false
  const mergeDate = options.mergeDate ?? new Date().toISOString().slice(0, 10)
  const clusters = new Map<string, Candidate[]>()
  let excludedRecycleBin = 0
  sources.forEach((source, sourceIndex) => {
    source.document.entries.forEach((entry) => {
      if (entry.inRecycleBin && !includeRecycleBin) { excludedRecycleBin += 1; return }
      const uuid = mergeUuid(sourceIndex, entry.uuid)
      clusters.set(uuid, [...(clusters.get(uuid) ?? []), { entry: { ...entry, uuid }, sourceIndex, sourceName: source.name }])
    })
  })
  const entries: MergedEntry[] = []
  const bySource: Record<string, number> = Object.fromEntries(sources.map((source) => [source.name, 0]))
  for (const candidates of clusters.values()) {
    const [winner, ...losers] = sortNewestFirst(candidates)
    const merged = foldLosers(winner, losers, mergeDate)
    bySource[merged.sourceName] = (bySource[merged.sourceName] ?? 0) + 1
    entries.push(merged)
  }
  // Keep the group hierarchy (union; the recycle bin follows the exclusion setting)
  const groups = new Map<string, KeePassGroup>()
  for (const source of sources) for (const group of source.document.groups) {
    if (group.inRecycleBin && !includeRecycleBin) continue
    const key = pathKey(group.path)
    if (!groups.has(key)) groups.set(key, group)
  }
  for (const entry of entries) for (let depth = 1; depth <= entry.groupPath.length; depth += 1) {
    const key = pathKey(entry.groupPath.slice(0, depth))
    if (!groups.has(key)) groups.set(key, { path: entry.groupPath.slice(0, depth), inRecycleBin: false })
  }
  const unifyCandidates = findUnifyCandidates(entries)
  const notesCandidates = findNotesCandidates(entries)
  const document: KeePassDocument = {
    format: 'xml', databaseName: sources.map((source) => source.document.databaseName || source.name).filter(Boolean).join(' + '),
    groups: [...groups.values()], entries,
  }
  const summary: MergeSummary = {
    files: sources.map((source) => ({ name: source.name, entries: source.document.entries.length, recycleBin: source.document.entries.filter((entry) => entry.inRecycleBin).length, groups: source.document.groups.length })),
    adopted: entries.length, identical: entries.filter((entry) => entry.status === 'identical').length, updated: entries.filter((entry) => entry.status === 'updated').length,
    added: entries.filter((entry) => entry.status === 'single').length, bySource, unifyCandidates: unifyCandidates.length, notesCandidates: notesCandidates.length, excludedRecycleBin,
  }
  return { document, entries, unifyCandidates, notesCandidates, summary }
}

// ---------------------------------------------------------------- verify

export interface MergeVerifyResult {
  ok: boolean
  /** Total (in-scope) UUIDs in each XML, and how many were found in the merge result. */
  expectedUuids: number
  foundUuids: number
  /** Number of adopted fields (Title/UserName/Password/URL/otp) verified by SHA-256. */
  fieldsChecked: number
  /** Number of checks that a losing version's notes are contained in full in the merged notes. */
  notesChecked: number
  mismatches: Array<{ uuid: string; fullPath: string; field: string; reason: string }>
}

/** Verifies that every UUID in each XML is in the result, that the SHA-256 of each field of the adopted
 * (newest) version matches the result, and that the notes of every version are still there. */
export async function verifyMerge(sources: MergeSource[], result: Pick<MergeResult, 'document'>, options: MergeOptions = {}): Promise<MergeVerifyResult> {
  const includeRecycleBin = options.includeRecycleBin ?? false
  const merged = new Map(result.document.entries.map((entry) => [entry.uuid, entry]))
  const mismatches: MergeVerifyResult['mismatches'] = []
  const clusters = new Map<string, Candidate[]>()
  sources.forEach((source, sourceIndex) => { for (const entry of source.document.entries) { if (entry.inRecycleBin && !includeRecycleBin) continue; const uuid = mergeUuid(sourceIndex, entry.uuid); clusters.set(uuid, [...(clusters.get(uuid) ?? []), { entry, sourceIndex, sourceName: source.name }]) } })
  let foundUuids = 0, fieldsChecked = 0, notesChecked = 0
  for (const [uuid, candidates] of clusters) {
    const found = merged.get(uuid)
    const winner = sortNewestFirst(candidates)[0].entry
    const fullPath = fullPathOf(winner)
    if (!found) { mismatches.push({ uuid, fullPath, field: 'entry', reason: t('統合結果に UUID がありません') }); continue }
    foundUuids += 1
    const checks: Array<[string, string, string]> = [['Title', winner.title, found.title], ['UserName', winner.username, found.username], ['Password', winner.password, found.password], ['URL', winner.url, found.url]]
    if (winner.otp) checks.push(['otp', winner.otp, found.otp])
    for (const [field, expected, actual] of checks) {
      fieldsChecked += 1
      if (await sha256Hex(utf8(expected)) !== await sha256Hex(utf8(actual))) {
        mismatches.push({ uuid, fullPath, field, reason: t('SHA-256 不一致') })
      }
    }
    for (const candidate of candidates) {
      if (!candidate.entry.notes.trim()) continue
      notesChecked += 1
      if (!found.notes.includes(candidate.entry.notes.trim())) mismatches.push({ uuid, fullPath, field: 'Notes', reason: t('{sourceName} の備考が欠けています', { sourceName: candidate.sourceName }) })
    }
  }
  return { ok: mismatches.length === 0 && foundUuids === clusters.size, expectedUuids: clusters.size, foundUuids, fieldsChecked, notesChecked, mismatches }
}

// ---------------------------------------------------------------- notes candidates → Key Vault entries

/**
 * Adds the approved candidates found in notes as sibling entries `parent title / label` in the parent's
 * group. (In the KagiHub tree only groups can have children, so they go next to the login, not under it.)
 * The parent is looked up by full path under `space` + `parentId`. Candidates with no parent count as
 * skipped.
 */
export function applyNotesCandidates(vault: VaultEntry[], candidates: NotesCandidate[], byUuid: Map<string, KeePassEntry>, options: { space: SpaceKind; parentId?: string | null; now?: () => string }): { entries: VaultEntry[]; added: number; skipped: number } {
  const now = options.now ?? (() => new Date().toISOString())
  const entries = [...vault]
  let added = 0, skipped = 0
  const locate = (path: string[]): VaultEntry | undefined => {
    let parentId: string | null = options.parentId ?? null
    let found: VaultEntry | undefined
    for (let depth = 0; depth < path.length; depth += 1) {
      const wantKind = depth === path.length - 1 ? 'login' : 'group'
      found = entries.find((entry) => entry.space === options.space && entry.parentId === parentId && entry.kind === wantKind && lower(entry.title) === lower(path[depth]))
      if (!found) return undefined
      parentId = found.id
    }
    return found
  }
  for (const candidate of candidates) {
    const source = byUuid.get(candidate.parentUuid)
    const parent = source ? locate([...source.groupPath, source.title || t('(無題)')]) : undefined
    if (!parent) { skipped += 1; continue }
    const field: CredentialField = { id: crypto.randomUUID(), label: candidate.label, purpose: candidate.purpose, value: candidate.value, sensitive: candidate.sensitive, autofill: candidate.purpose === 'username' || candidate.purpose === 'password' || candidate.purpose === 'email' }
    entries.push({
      id: crypto.randomUUID(), parentId: parent.parentId, kind: 'login', title: candidate.title, description: t('備考から分離 ({parentPath})', { parentPath: candidate.parentPath }), environment: parent.environment, ownerLabel: parent.ownerLabel,
      url: parent.url, fields: [field], tags: [...new Set([...parent.tags, t('KeePass取込'), t('備考由来')])], favorite: false, updatedAt: now(), space: options.space,
    })
    added += 1
  }
  return { entries, added, skipped }
}

// ---------------------------------------------------------------- KeePass XML 2.x writer

const escapeXml = (value: string) => value.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;')
const xmlTime = (value: string | undefined, fallback: string) => (value ?? fallback)
const strings = (entry: KeePassEntry): KeePassCustomField[] => [
  { key: 'Title', value: entry.title, protected: false }, { key: 'UserName', value: entry.username, protected: false }, { key: 'Password', value: entry.password, protected: true },
  { key: 'URL', value: entry.url, protected: false }, { key: 'Notes', value: entry.notes, protected: false },
  ...entry.extraUrls.map((url, index) => ({ key: index === 0 ? 'KP2A_URL' : `KP2A_URL_${index}`, value: url, protected: false })),
  ...(entry.otp ? [{ key: 'otp', value: entry.otp, protected: true }] : []),
  ...entry.custom,
]

function entryXml(entry: KeePassEntry, history: KeePassEntry[], indent: string, now: string): string {
  const lines = [`${indent}<Entry>`, `${indent}\t<UUID>${escapeXml(entry.uuid)}</UUID>`, `${indent}\t<IconID>0</IconID>`, `${indent}\t<Tags>${escapeXml(entry.tags.join(';'))}</Tags>`, `${indent}\t<Times>`,
    `${indent}\t\t<CreationTime>${xmlTime(entry.created, now)}</CreationTime>`, `${indent}\t\t<LastModificationTime>${xmlTime(entry.modified, now)}</LastModificationTime>`, `${indent}\t\t<LastAccessTime>${xmlTime(entry.modified, now)}</LastAccessTime>`,
    `${indent}\t\t<ExpiryTime>${xmlTime(entry.expires, now)}</ExpiryTime>`, `${indent}\t\t<Expires>${entry.expires ? 'True' : 'False'}</Expires>`, `${indent}\t\t<UsageCount>0</UsageCount>`, `${indent}\t\t<LocationChanged>${xmlTime(entry.modified, now)}</LocationChanged>`, `${indent}\t</Times>`]
  for (const field of strings(entry)) lines.push(`${indent}\t<String>`, `${indent}\t\t<Key>${escapeXml(field.key)}</Key>`, `${indent}\t\t<Value${field.protected ? ' ProtectInMemory="True"' : ''}>${escapeXml(field.value)}</Value>`, `${indent}\t</String>`)
  if (history.length === 0) lines.push(`${indent}\t<History />`)
  else { lines.push(`${indent}\t<History>`); for (const previous of history) lines.push(entryXml(previous, [], `${indent}\t\t`, now)); lines.push(`${indent}\t</History>`) }
  lines.push(`${indent}</Entry>`)
  return lines.join('\n')
}

function derivedUuid(path: string[]): string {
  // Deterministic 16-byte UUID (Base64): four rounds of FNV-1a over the path (KeePass only needs it to be
  // unique)
  const bytes = new Uint8Array(16)
  let hash = 0x811c9dc5
  const text = path.join('\u0000')
  for (let round = 0; round < 4; round += 1) {
    for (let index = 0; index < text.length; index += 1) { hash ^= text.charCodeAt(index) + round; hash = Math.imul(hash, 0x01000193) >>> 0 }
    bytes.set([hash & 0xff, (hash >>> 8) & 0xff, (hash >>> 16) & 0xff, (hash >>> 24) & 0xff], round * 4)
  }
  return btoa(String.fromCharCode(...bytes))
}

/** Writes the merge result as (plaintext) KeePass XML 2.x. The losing versions go into History. */
export function toKeePassXml(result: Pick<MergeResult, 'document' | 'entries'>, options: { now?: string } = {}): string {
  const now = options.now ?? new Date().toISOString()
  const history = new Map(result.entries.map((entry) => [entry.uuid, entry.previousVersions]))
  interface Node { name: string; path: string[]; children: Map<string, Node>; entries: KeePassEntry[] }
  const root: Node = { name: result.document.databaseName || 'Merged', path: [], children: new Map(), entries: [] }
  const ensure = (path: string[]): Node => { let node = root; for (let depth = 0; depth < path.length; depth += 1) { const key = lower(path[depth]); let next = node.children.get(key); if (!next) { next = { name: path[depth], path: path.slice(0, depth + 1), children: new Map(), entries: [] }; node.children.set(key, next) } node = next } return node }
  for (const group of result.document.groups) ensure(group.path)
  for (const entry of result.document.entries) ensure(entry.groupPath).entries.push(entry)
  const lines: string[] = []
  const writeGroup = (node: Node, indent: string, uuid: string) => {
    lines.push(`${indent}<Group>`, `${indent}\t<UUID>${uuid}</UUID>`, `${indent}\t<Name>${escapeXml(node.name)}</Name>`, `${indent}\t<Notes></Notes>`, `${indent}\t<IconID>48</IconID>`, `${indent}\t<IsExpanded>True</IsExpanded>`)
    for (const entry of node.entries) lines.push(entryXml(entry, history.get(entry.uuid) ?? [], `${indent}\t`, now))
    for (const childNode of node.children.values()) writeGroup(childNode, `${indent}\t`, derivedUuid(childNode.path))
    lines.push(`${indent}</Group>`)
  }
  lines.push('<?xml version="1.0" encoding="utf-8" standalone="yes"?>', '<KeePassFile>', '\t<Meta>', '\t\t<Generator>Key Vault keepass-merge</Generator>', `\t\t<DatabaseName>${escapeXml(root.name)}</DatabaseName>`, `\t\t<DatabaseNameChanged>${now}</DatabaseNameChanged>`, '\t\t<RecycleBinEnabled>True</RecycleBinEnabled>', '\t\t<RecycleBinUUID>AAAAAAAAAAAAAAAAAAAAAA==</RecycleBinUUID>', '\t</Meta>', '\t<Root>')
  writeGroup(root, '\t\t', derivedUuid(['#root']))
  lines.push('\t</Root>', '</KeePassFile>', '')
  return lines.join('\n')
}
