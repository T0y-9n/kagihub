import type { AttachmentBlob } from '../vault/attachments'
import type { SpaceKind, VaultEntry } from '../vault/types'
import {
  applyKeePassImport,
  englishText,
  keePassItemKind,
  planKeePassImport,
  type KeePassDocument,
  type KeePassEntry,
  type KeePassPlan,
  type KeePassPlanRow,
} from './keepass'
import { t, tKey } from '../../i18n/translate.ts'

export interface KeePassSyncUpdate {
  entryId: string
  title: string
  winner: 'keepass' | 'vault'
  incoming: VaultEntry
}

export interface KeePassSyncDeletion {
  entryId: string
  title: string
}

export interface KeePassSyncPlan {
  space: SpaceKind
  sourceName?: string
  entries: VaultEntry[]
  incomingHistoryEntries: VaultEntry[]
  attachmentBlobs: AttachmentBlob[]
  addedEntryIds: string[]
  updates: KeePassSyncUpdate[]
  deletedOnKeePass: KeePassSyncDeletion[]
  summary: { add: number; updateFromKeePass: number; updateFromVault: number; deletedOnKeePass: number }
}

export interface KeePassSyncApplyResult {
  entries: VaultEntry[]
  incomingHistoryEntries: VaultEntry[]
  attachmentBlobs: AttachmentBlob[]
  added: number
  updated: number
  deleted: number
}

export function vaultIdFromKeePassUuid(uuid: string): string | undefined {
  let bytes: Uint8Array
  try { bytes = Uint8Array.from(atob(uuid), (character) => character.charCodeAt(0)) }
  catch { return undefined }
  if (bytes.length !== 16) return undefined
  const hex = [...bytes].map((value) => value.toString(16).padStart(2, '0')).join('')
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`
}

const SPACE_GROUP_NAMES: Record<SpaceKind, string> = { shared: tKey('共有'), personal: tKey('個人') }

/**
 * The space a top-level group stands for in an exported file. The export names the groups in the language
 * it was made in. The English names are common words, so they count only in a file made by the export:
 * it still has the exported database name, or nothing but space groups at the top.
 */
function spaceGroupReader(document: KeePassDocument): (name: string | undefined) => SpaceKind | undefined {
  const spaceOf = (name: string | undefined, translate: (text: string) => string) =>
    (Object.keys(SPACE_GROUP_NAMES) as SpaceKind[]).find((space) => translate(SPACE_GROUP_NAMES[space]) === name)
  const top = document.groups.filter((group) => group.path.length === 1 && !group.inRecycleBin)
  const exported = document.databaseName === englishText(tKey('鍵ハブ書き出し'))
    || (top.length > 0 && top.every((group) => spaceOf(group.path[0], englishText)) && document.entries.every((entry) => entry.groupPath.length > 0))
  return (name) => spaceOf(name, (text) => text) ?? (exported ? spaceOf(name, englishText) : undefined)
}

function emptyStats(entry: KeePassEntry) {
  return {
    groups: 0, entries: 1, totp: entry.otp ? 1 : 0, totpErrors: entry.otpError ? 1 : 0,
    attachmentsImported: 0, attachmentsSkipped: entry.attachments.length, attachmentNames: [...entry.attachments],
    duplicates: 0, conflicts: 1, recycleBinEntries: 0, historyEntries: entry.historyCount, missingReferences: 0,
  }
}

function asOverwrite(
  entry: KeePassEntry, previous: VaultEntry, existing: VaultEntry[], document: KeePassDocument, space: SpaceKind,
  attachments: Pick<KeePassPlanRow, 'attachmentsTaken' | 'attachmentsLeft'>, vaultIds: ReadonlyMap<string, string>,
): { entry: VaultEntry; attachmentBlobs: AttachmentBlob[] } {
  const source = { ...entry, groupPath: [] }
  const row: KeePassPlanRow = {
    entry: source, fullPath: source.title || t('(無題)'), conflictWith: previous, duplicateInSource: false,
    excluded: false, attachmentsTaken: attachments.attachmentsTaken, attachmentsLeft: attachments.attachmentsLeft,
  }
  const plan: KeePassPlan = { document: { ...document, groups: [], entries: [source] }, rows: [row], groups: [], stats: emptyStats(source) }
  const applied = applyKeePassImport(plan, existing, { space, parentId: previous.parentId, conflict: 'overwrite', sync: true, vaultIds })
  return { entry: applied.entries.find((candidate) => candidate.id === previous.id)!, attachmentBlobs: applied.attachmentBlobs }
}

/** The item's content as text, whatever order its members are in. The dates of the item itself are not content. */
function comparable(entry: VaultEntry): string {
  const { updatedAt: _updatedAt, createdAt: _createdAt, ...content } = entry
  return JSON.stringify(content, (_key, value: unknown) => value && typeof value === 'object' && !Array.isArray(value)
    ? Object.fromEntries(Object.entries(value).sort(([left], [right]) => left < right ? -1 : left > right ? 1 : 0)) : value)
}

export function planKeePassSync(
  document: KeePassDocument, existing: VaultEntry[], options: { space: SpaceKind; attachmentRoomBytes?: number },
): KeePassSyncPlan {
  if (document.format !== 'kdbx') throw new Error(t('KeePass のファイルとの同期には KDBX を選んでください。'))
  const inSpace = new Map(existing.filter((entry) => entry.space === options.space && entry.kind !== 'group').map((entry) => [entry.id, entry]))
  const groupSpace = spaceGroupReader(document)
  const portableSpaces = new Set(document.groups.flatMap((group) => group.path.length === 1 ? groupSpace(group.path[0]) ?? [] : []))
  const withoutSpaceGroup = (path: string[]) => groupSpace(path[0]) === options.space ? path.slice(1) : path
  const selectedEntries = portableSpaces.size > 0 ? document.entries.filter((entry) => groupSpace(entry.groupPath[0]) === options.space) : document.entries
  const active = selectedEntries.filter((entry) => !entry.inRecycleBin).map((entry) => ({ ...entry, groupPath: withoutSpaceGroup(entry.groupPath) }))
  const attachmentPlan = planKeePassImport({ ...document, groups: [], entries: active }, [], {
    space: options.space, attachmentRoomBytes: options.attachmentRoomBytes,
  })
  const attachmentRows = new Map(attachmentPlan.rows.map((row) => [row.entry.uuid, row]))
  const activeVaultIds = new Set(active.flatMap((entry) => {
    const id = vaultIdFromKeePassUuid(entry.uuid)
    return id ? [id] : []
  }))
  const deletedUuids = new Set([
    ...document.entries.filter((entry) => entry.inRecycleBin).map((entry) => entry.uuid),
    ...(portableSpaces.size === 0 || portableSpaces.has(options.space) ? document.deletedObjectUuids ?? [] : []),
  ])
  const deletedOnKeePass = [...deletedUuids].flatMap((uuid) => {
    const id = vaultIdFromKeePassUuid(uuid)
    const entry = id && !activeVaultIds.has(id) ? inSpace.get(id) : undefined
    return entry ? [{ entryId: entry.id, title: entry.title }] : []
  }).filter((item, index, all) => all.findIndex((candidate) => candidate.entryId === item.entryId) === index)

  // The file names a reference's target by its KDBX UUID; every entry gets its vault id before any is applied.
  const existingIds = new Set(existing.map((entry) => entry.id))
  const vaultIds = new Map(document.entries.flatMap((entry) => {
    const id = vaultIdFromKeePassUuid(entry.uuid)
    return id && existingIds.has(id) ? [[entry.uuid, id] as const] : []
  }))
  for (const entry of active) {
    const id = vaultIdFromKeePassUuid(entry.uuid)
    if (!id || !inSpace.has(id)) vaultIds.set(entry.uuid, crypto.randomUUID())
  }

  let nextEntries = [...existing]
  const updates: KeePassSyncUpdate[] = []
  const incomingHistoryEntries: VaultEntry[] = []
  const additions: KeePassEntry[] = []
  const attachmentBlobsById = new Map<string, AttachmentBlob>()

  for (const source of active) {
    const id = vaultIdFromKeePassUuid(source.uuid)
    const current = id ? inSpace.get(id) : undefined
    if (!current) { additions.push(source); continue }
    const attachmentRow = attachmentRows.get(source.uuid)!
    const prepared = asOverwrite(source, current, nextEntries, document, options.space, attachmentRow, vaultIds)
    const incoming = prepared.entry
    for (const blob of prepared.attachmentBlobs) attachmentBlobsById.set(blob.id, blob)
    if (comparable(incoming) === comparable(current)) continue
    // An entry that no longer reads as the item's kind has lost its metadata; it must not replace the item.
    const winner = Date.parse(source.modified ?? '') > Date.parse(current.updatedAt) && keePassItemKind(source) === current.kind ? 'keepass' : 'vault'
    updates.push({ entryId: current.id, title: current.title, winner, incoming })
    if (winner === 'keepass') nextEntries = nextEntries.map((entry) => entry.id === current.id && entry.space === current.space ? incoming : entry)
    else incomingHistoryEntries.push(incoming)
  }

  let addedEntryIds: string[] = []
  if (additions.length) {
    const additionDocument: KeePassDocument = {
      ...document, groups: document.groups.filter((group) => portableSpaces.size === 0 || groupSpace(group.path[0]) === options.space)
        .map((group) => ({ ...group, path: withoutSpaceGroup(group.path) })), entries: additions,
    }
    const importPlan = planKeePassImport(additionDocument, nextEntries, { space: options.space })
    for (const row of importPlan.rows) {
      const attachmentRow = attachmentRows.get(row.entry.uuid)
      if (attachmentRow) {
        row.attachmentsTaken = attachmentRow.attachmentsTaken
        row.attachmentsLeft = attachmentRow.attachmentsLeft
      }
    }
    const beforeIds = new Set(nextEntries.map((entry) => `${entry.space}:${entry.id}`))
    const applied = applyKeePassImport(importPlan, nextEntries, { space: options.space, conflict: 'keep-both', vaultIds })
    nextEntries = applied.entries
    for (const blob of applied.attachmentBlobs) attachmentBlobsById.set(blob.id, blob)
    addedEntryIds = nextEntries.filter((entry) => !beforeIds.has(`${entry.space}:${entry.id}`)).map((entry) => entry.id)
  }

  const summary = {
    add: addedEntryIds.filter((id) => nextEntries.find((entry) => entry.id === id)?.kind !== 'group').length,
    updateFromKeePass: updates.filter((update) => update.winner === 'keepass').length,
    updateFromVault: updates.filter((update) => update.winner === 'vault').length,
    deletedOnKeePass: deletedOnKeePass.length,
  }
  return { space: options.space, sourceName: document.sourceName, entries: nextEntries, incomingHistoryEntries,
    attachmentBlobs: [...attachmentBlobsById.values()], addedEntryIds, updates, deletedOnKeePass, summary }
}

export function applyKeePassSync(plan: KeePassSyncPlan, deleteEntryIds: ReadonlySet<string>): KeePassSyncApplyResult {
  const allowed = new Set(plan.deletedOnKeePass.map((entry) => entry.entryId))
  const selected = new Set([...deleteEntryIds].filter((id) => allowed.has(id)))
  return {
    entries: plan.entries.filter((entry) => !selected.has(entry.id)),
    incomingHistoryEntries: plan.incomingHistoryEntries.filter((entry) => !selected.has(entry.id)),
    attachmentBlobs: plan.attachmentBlobs,
    added: plan.summary.add,
    updated: plan.summary.updateFromKeePass + plan.summary.updateFromVault,
    deleted: selected.size,
  }
}
