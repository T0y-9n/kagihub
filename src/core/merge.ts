import { validateEntryTree } from './tree'
import { keepNewestEntryVersions, mergeEntryHistoryLimitSettings, readEntryHistoryLimit, type EntryHistoryLimit } from './entryHistoryLimit'
import { type ChangeEvent, type DeletedVaultEntry, type Tombstone, type VaultDocument, type VaultEntry, type VaultEntryVersion, type VaultSettings } from './types'

export type EntryMergeState =
  | { kind: 'entry'; entry: VaultEntry }
  | { kind: 'deleted'; tombstone: Tombstone }
  | { kind: 'absent' }

export interface EntryMergeConflict {
  entryId: string
  reason: 'concurrent-update' | 'delete-update' | 'invalid-tree'
  changedFields: string[]
  base: EntryMergeState
  local: EntryMergeState
  remote: EntryMergeState
}

export interface VaultMergeResult {
  document: VaultDocument
  conflicts: EntryMergeConflict[]
  hasConflicts: boolean
}

function stableValue(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(stableValue)
  if (value && typeof value === 'object') {
    return Object.fromEntries(
      Object.entries(value as Record<string, unknown>)
        .sort(([left], [right]) => left.localeCompare(right))
        .map(([key, item]) => [key, stableValue(item)]),
    )
  }
  return value
}

function statesEqual(left: EntryMergeState, right: EntryMergeState): boolean {
  return JSON.stringify(stableValue(left)) === JSON.stringify(stableValue(right))
}

function documentState(document: VaultDocument, entryId: string): EntryMergeState {
  const tombstone = document.tombstones.find((item) => item.entryId === entryId)
  if (tombstone) return { kind: 'deleted', tombstone }
  const entry = document.entries.find((item) => item.id === entryId)
  return entry ? { kind: 'entry', entry } : { kind: 'absent' }
}

function stateIds(...documents: VaultDocument[]): string[] {
  const ids = new Set<string>()
  for (const document of documents) {
    for (const entry of document.entries) ids.add(entry.id)
    for (const tombstone of document.tombstones) ids.add(tombstone.entryId)
  }
  return [...ids].sort()
}

function conflictReason(local: EntryMergeState, remote: EntryMergeState): EntryMergeConflict['reason'] {
  return local.kind === 'deleted' || remote.kind === 'deleted' ? 'delete-update' : 'concurrent-update'
}

function valuesEqual(left: unknown, right: unknown): boolean {
  return JSON.stringify(stableValue(left)) === JSON.stringify(stableValue(right))
}

/** Item members merged as one value each. */
const WHOLE_VALUE_FIELDS = [
  'kind', 'title', 'templateId', 'archived', 'auditIgnore', 'travelSafe', 'reprompt', 'fillOnly', 'icon', 'customIcon', 'color',
  'passwordChangedAt', 'passwordMaxAgeDays', 'expiresAt', 'categoryKey', 'referenceCategoryId', 'searchAliases', 'searchPurpose',
  'description', 'environment', 'ownerLabel', 'idpOrigins', 'siteRotation', 'signInWith', 'browserFill', 'tags', 'favorite',
] as const satisfies readonly (keyof VaultEntry)[]

/** Members with their own merge step in mergeEntry. */
const OWN_MERGE_FIELDS = ['parentId', 'urls', 'fields', 'relatedIds', 'autoTypeRules', 'attachments'] as const satisfies readonly (keyof VaultEntry)[]

/** Members that identify or date the item and are never a conflict of content. */
const BOOKKEEPING_FIELDS = ['id', 'createdAt', 'updatedAt', 'updatedByDeviceId', 'revision', 'lastUsedAt'] as const satisfies readonly (keyof VaultEntry)[]
type BookkeepingField = typeof BOOKKEEPING_FIELDS[number]

// A member added to VaultEntry stops the build here until it is given a place above; a member in no
// list would silently keep the value of this device.
type UnmergedField = Exclude<keyof VaultEntry, typeof WHOLE_VALUE_FIELDS[number] | typeof OWN_MERGE_FIELDS[number] | BookkeepingField>
const EVERY_FIELD_IS_MERGED: [UnmergedField] extends [never] ? true : UnmergedField = true
void EVERY_FIELD_IS_MERGED

const KNOWN_ENTRY_FIELDS: ReadonlySet<string> = new Set([...WHOLE_VALUE_FIELDS, ...OWN_MERGE_FIELDS, ...BOOKKEEPING_FIELDS])

/** Members a later version of the app stored on an item. A save carries them over instead of dropping them everywhere. */
export function laterEntryMembers(entry: VaultEntry | undefined): Record<string, unknown> {
  return Object.fromEntries(Object.entries(entry ?? {}).filter(([name]) => !KNOWN_ENTRY_FIELDS.has(name)))
}

const KNOWN_DOCUMENT_FIELDS = {
  schemaVersion: true, vaultId: true, spaceId: true, name: true, createdAt: true, updatedAt: true, entries: true, tombstones: true,
  changes: true, entryVersions: true, deletedEntries: true, settings: true, staffRecovery: true,
} as const satisfies Record<keyof VaultDocument, true>

/** The same for members of the document itself. */
export function laterDocumentMembers(document: VaultDocument | undefined): Record<string, unknown> {
  return Object.fromEntries(Object.entries(document ?? {}).filter(([name]) => !Object.hasOwn(KNOWN_DOCUMENT_FIELDS, name)))
}

function changedEntryFields(base: VaultEntry, candidate: VaultEntry): string[] {
  return [...OWN_MERGE_FIELDS, ...WHOLE_VALUE_FIELDS]
    .filter((key) => key === 'attachments' ? !valuesEqual(base.attachments ?? [], candidate.attachments ?? [])
      : key === 'relatedIds' ? !valuesEqual(base.relatedIds ?? [], candidate.relatedIds ?? [])
      : !valuesEqual(base[key as keyof VaultEntry], candidate[key as keyof VaultEntry]))
}

function mergeValue<T>(base: T, local: T, remote: T): { value: T; conflict: boolean } {
  if (valuesEqual(local, remote)) return { value: local, conflict: false }
  if (valuesEqual(local, base)) return { value: remote, conflict: false }
  if (valuesEqual(remote, base)) return { value: local, conflict: false }
  return { value: local, conflict: true }
}

function mergeRecordArray<T extends { id: string }>(
  fieldName: 'fields' | 'urls' | 'attachments',
  base: T[],
  local: T[],
  remote: T[],
): { value: T[]; conflicts: string[] } {
  const baseMap = new Map(base.map((value) => [value.id, value]))
  const localMap = new Map(local.map((value) => [value.id, value]))
  const remoteMap = new Map(remote.map((value) => [value.id, value]))
  const ids = new Set([...baseMap.keys(), ...localMap.keys(), ...remoteMap.keys()])
  const merged = new Map<string, T>()
  const conflicts: string[] = []

  for (const id of ids) {
    const baseValue = baseMap.get(id)
    const localValue = localMap.get(id)
    const remoteValue = remoteMap.get(id)
    if (valuesEqual(localValue, remoteValue)) {
      if (localValue) merged.set(id, localValue)
      continue
    }
    if (valuesEqual(localValue, baseValue)) {
      if (remoteValue) merged.set(id, remoteValue)
      continue
    }
    if (valuesEqual(remoteValue, baseValue)) {
      if (localValue) merged.set(id, localValue)
      continue
    }
    if (!baseValue || !localValue || !remoteValue) {
      conflicts.push(`${fieldName}.${id}`)
      if (localValue) merged.set(id, localValue)
      continue
    }

    const keys = new Set([...Object.keys(baseValue), ...Object.keys(localValue), ...Object.keys(remoteValue)])
    const next: Record<string, unknown> = { id }
    for (const key of keys) {
      if (key === 'id') continue
      const result = mergeValue(
        (baseValue as Record<string, unknown>)[key],
        (localValue as Record<string, unknown>)[key],
        (remoteValue as Record<string, unknown>)[key],
      )
      next[key] = result.value
      if (result.conflict) conflicts.push(`${fieldName}.${id}.${key}`)
    }
    merged.set(id, next as T)
  }

  const order = [...local.map((value) => value.id), ...remote.map((value) => value.id)]
  return {
    value: [...merged.values()].sort((left, right) => order.indexOf(left.id) - order.indexOf(right.id)),
    conflicts,
  }
}

function mergeConcurrentEntry(base: VaultEntry, local: VaultEntry, remote: VaultEntry): {
  entry: VaultEntry
  changedFields: string[]
} {
  const localChanges = changedEntryFields(base, local)
  const remoteChanges = changedEntryFields(base, remote)
  // Moving an entry changes its full path. Combining that move with an edit from another
  // device is deliberately never silent, even if the changed properties differ.
  if ((localChanges.includes('parentId') && remoteChanges.length > 0) ||
      (remoteChanges.includes('parentId') && localChanges.length > 0)) {
    return { entry: local, changedFields: [...new Set([...localChanges, ...remoteChanges])] }
  }

  const changedBinding = (fields: string[]) => fields.some(key => ['fields', 'urls', 'kind'].includes(key))
  if ((localChanges.includes('siteRotation') && changedBinding(remoteChanges)) ||
      (remoteChanges.includes('siteRotation') && changedBinding(localChanges))) {
    return { entry: local, changedFields: [...new Set([...localChanges, ...remoteChanges])] }
  }
  const entry: VaultEntry = { ...local, fields: [...local.fields], urls: [...local.urls],
    autoTypeRules: local.autoTypeRules?.map((rule) => ({ ...rule })), tags: [...local.tags] }
  const localLastUsedAt = local.lastUsedAt
  const remoteLastUsedAt = remote.lastUsedAt
  const localLastUsedTime = localLastUsedAt ? Date.parse(localLastUsedAt) : Number.NaN
  const remoteLastUsedTime = remoteLastUsedAt ? Date.parse(remoteLastUsedAt) : Number.NaN
  if (!Number.isFinite(localLastUsedTime)) entry.lastUsedAt = Number.isFinite(remoteLastUsedTime) ? remoteLastUsedAt : localLastUsedAt
  else if (!Number.isFinite(remoteLastUsedTime)) entry.lastUsedAt = localLastUsedAt
  else entry.lastUsedAt = localLastUsedTime >= remoteLastUsedTime ? localLastUsedAt : remoteLastUsedAt
  const conflicts: string[] = []
  const parent = mergeValue(base.parentId, local.parentId, remote.parentId)
  entry.parentId = parent.value
  if (parent.conflict) conflicts.push('parentId')
  for (const key of WHOLE_VALUE_FIELDS) {
    const result = mergeValue(base[key], local[key], remote[key])
    ;(entry as unknown as Record<string, unknown>)[key] = result.value
    if (result.conflict) conflicts.push(key)
  }
  const fields = mergeRecordArray('fields', base.fields, local.fields, remote.fields)
  const urls = mergeRecordArray('urls', base.urls, local.urls, remote.urls)
  entry.fields = fields.value
  entry.urls = urls.value
  // Files merge one by one like fields: a file added on each device keeps both, a removal on one
  // device wins over an untouched copy on the other. The content pool is unioned in mergeSettings.
  const attachments = mergeRecordArray('attachments', base.attachments ?? [], local.attachments ?? [], remote.attachments ?? [])
  if (attachments.value.length) entry.attachments = attachments.value.map((attachment) => ({ ...attachment }))
  else delete entry.attachments
  const autoTypeRules = mergeValue(base.autoTypeRules, local.autoTypeRules, remote.autoTypeRules)
  entry.autoTypeRules = autoTypeRules.value?.map((rule) => ({ ...rule }))
  if (autoTypeRules.conflict) conflicts.push('autoTypeRules')
  const relatedIds = mergeValue(base.relatedIds ?? [], local.relatedIds ?? [], remote.relatedIds ?? [])
  if (relatedIds.value.length) entry.relatedIds = [...relatedIds.value]
  else delete entry.relatedIds
  if (relatedIds.conflict) conflicts.push('relatedIds')
  conflicts.push(...fields.conflicts, ...urls.conflicts, ...attachments.conflicts)
  entry.revision = Math.max(local.revision, remote.revision) + 1
  entry.updatedAt = local.updatedAt > remote.updatedAt ? local.updatedAt : remote.updatedAt
  entry.updatedByDeviceId = local.updatedAt >= remote.updatedAt ? local.updatedByDeviceId : remote.updatedByDeviceId
  return { entry, changedFields: conflicts }
}

function mergeEvents(...eventSets: ChangeEvent[][]): ChangeEvent[] {
  const events = new Map<string, ChangeEvent>()
  for (const eventSet of eventSets) for (const event of eventSet) events.set(event.id, event)
  return [...events.values()].sort((left, right) => left.at.localeCompare(right.at) || left.id.localeCompare(right.id))
}

/** Content the common version had and one side has dropped since: a person emptied it, so the other copy goes too. */
function withoutDropped<T>(base: T[] | undefined, side: T[] | undefined, other: T[] | undefined, identity: (item: T) => string, stillHeld: (item: T) => boolean): T[] {
  const before = new Set((base ?? []).map(identity)), here = new Set((side ?? []).map(identity))
  return (other ?? []).filter((item) => !before.has(identity(item)) || here.has(identity(item)) || !stillHeld(item))
}

function versionIdentity(version: VaultEntryVersion): string {
  return JSON.stringify([version.entryId, version.revision, version.updatedAt, version.updatedByDeviceId, stableValue(version.snapshot)])
}

/** Deleting an item drops its versions as well; only a side that still holds the item has cleared its history. */
function versionsKeptBy(side: VaultDocument): (version: VaultEntryVersion) => boolean {
  const held = new Set(side.entries.map((entry) => entry.id))
  return (version) => held.has(version.entryId)
}

/** Restoring an item drops its trash copy as well; only a side that still lists the deletion has emptied it. */
function trashKeptBy(side: VaultDocument): (item: DeletedVaultEntry) => boolean {
  const deleted = new Set(side.tombstones.map((item) => `${item.entryId} ${item.deletedAt}`))
  return (item) => deleted.has(`${item.entryId} ${item.deletedAt}`)
}

/**
 * Union of every side's versions, less what a side cleared. Each item keeps up to the space's limit, but never fewer than a
 * side already kept for it: a limit lowered on one device must not drop versions during sync that
 * the person has not trimmed yet. The union growing past every side is still capped.
 */
function mergeEntryVersions(activeEntryIds: Set<string>, limit: EntryHistoryLimit, ...versionSets: (VaultEntryVersion[] | undefined)[]): VaultEntryVersion[] {
  const keptBySide = new Map<string, number>()
  for (const versionSet of versionSets) {
    const counts = new Map<string, number>()
    for (const version of versionSet ?? []) counts.set(version.entryId, (counts.get(version.entryId) ?? 0) + 1)
    for (const [entryId, count] of counts) keptBySide.set(entryId, Math.max(keptBySide.get(entryId) ?? 0, count))
  }
  const unique = new Map<string, VaultEntryVersion>()
  for (const versionSet of versionSets) {
    for (const version of versionSet ?? []) {
      if (!activeEntryIds.has(version.entryId) || version.snapshot.id !== version.entryId) continue
      const identity = versionIdentity(version)
      if (!unique.has(identity)) unique.set(identity, version)
    }
  }
  return keepNewestEntryVersions([...unique.values()], (entryId) =>
    limit === null ? null : Math.max(limit, keptBySide.get(entryId) ?? 0))
}

function trashIdentity(item: DeletedVaultEntry): string {
  return `${item.entryId} ${item.deletedAt}`
}

function mergeDeletedEntries(deletedIds: Set<string>, ...sets: (DeletedVaultEntry[] | undefined)[]): DeletedVaultEntry[] {
  const merged = new Map<string, DeletedVaultEntry>()
  for (const entry of sets.flatMap((items) => items ?? [])) {
    if (!deletedIds.has(entry.entryId)) continue
    const current = merged.get(entry.entryId)
    if (!current || entry.deletedAt > current.deletedAt) merged.set(entry.entryId, structuredClone(entry))
  }
  return [...merged.values()].sort((left, right) => right.deletedAt.localeCompare(left.deletedAt))
}

export function mergeVaultDocuments(
  base: VaultDocument,
  local: VaultDocument,
  remote: VaultDocument,
): VaultMergeResult {
  if (base.vaultId !== local.vaultId || base.vaultId !== remote.vaultId ||
      base.spaceId !== local.spaceId || base.spaceId !== remote.spaceId) {
    throw new Error('Cannot merge documents from different vaults or spaces')
  }
  validateEntryTree(base.entries)
  return mergeAgainstBase(base, local, remote)
}

/** `base` may name folders it does not hold: versions gathered per item need not form one tree. */
function mergeAgainstBase(base: VaultDocument, local: VaultDocument, remote: VaultDocument): VaultMergeResult {
  validateEntryTree(local.entries)
  validateEntryTree(remote.entries)

  const entries = new Map<string, VaultEntry>()
  const tombstones = new Map<string, Tombstone>()
  const conflicts: EntryMergeConflict[] = []

  for (const entryId of stateIds(base, local, remote)) {
    const baseState = documentState(base, entryId)
    const localState = documentState(local, entryId)
    const remoteState = documentState(remote, entryId)
    const localChanged = !statesEqual(baseState, localState)
    const remoteChanged = !statesEqual(baseState, remoteState)

    let selected: EntryMergeState
    if (!localChanged && remoteChanged) selected = remoteState
    else if (localChanged && !remoteChanged) selected = localState
    else if (!localChanged && !remoteChanged) selected = baseState
    else if (statesEqual(localState, remoteState)) selected = localState
    else if (baseState.kind === 'entry' && localState.kind === 'entry' && remoteState.kind === 'entry') {
      const merged = mergeConcurrentEntry(baseState.entry, localState.entry, remoteState.entry)
      selected = { kind: 'entry', entry: merged.entry }
      if (merged.changedFields.length > 0) {
        conflicts.push({ entryId, reason: 'concurrent-update', changedFields: merged.changedFields,
          base: baseState, local: localState, remote: remoteState })
      }
    } else {
      conflicts.push({ entryId, reason: conflictReason(localState, remoteState), changedFields: ['entry'], base: baseState, local: localState, remote: remoteState })
      // The local state is only a provisional display state. Both sides remain intact in the conflict object,
      // and callers must not upload while conflicts exist.
      selected = localState
    }

    if (selected.kind === 'entry') entries.set(entryId, selected.entry)
    if (selected.kind === 'deleted') tombstones.set(entryId, selected.tombstone)
  }

  const order = new Map(local.entries.map((entry, index) => [entry.id, index]))
  let mergedEntries = [...entries.values()].sort((left, right) => {
    const leftOrder = order.get(left.id) ?? Number.MAX_SAFE_INTEGER
    const rightOrder = order.get(right.id) ?? Number.MAX_SAFE_INTEGER
    return leftOrder - rightOrder || left.id.localeCompare(right.id)
  })

  try {
    validateEntryTree(mergedEntries)
  } catch {
    for (const entryId of stateIds(base, local, remote)) {
      const baseState = documentState(base, entryId)
      const localState = documentState(local, entryId)
      const remoteState = documentState(remote, entryId)
      if ((!statesEqual(baseState, localState) || !statesEqual(baseState, remoteState)) &&
          !conflicts.some((conflict) => conflict.entryId === entryId)) {
        conflicts.push({
          entryId,
          reason: 'invalid-tree',
          changedFields: ['parentId'],
          base: baseState,
          local: localState,
          remote: remoteState,
        })
      }
    }
    // A cross-device combination can create a cycle even though both individual documents are valid.
    // Keep the valid local tree as the provisional view; remote states remain available in conflicts.
    mergedEntries = local.entries.map((entry) => ({ ...entry }))
    tombstones.clear()
    for (const tombstone of local.tombstones) tombstones.set(tombstone.entryId, { ...tombstone })
  }

  const settings = { ...mergeSettings(local.settings, remote.settings), ...mergeGeneratedPasswords(base.settings, local.settings, remote.settings),
    ...mergePersonalLists(base.settings, local.settings, remote.settings) }
  const document: VaultDocument = {
    ...local,
    updatedAt: local.updatedAt > remote.updatedAt ? local.updatedAt : remote.updatedAt,
    entries: mergedEntries,
    tombstones: [...tombstones.values()].sort((left, right) => left.deletedAt.localeCompare(right.deletedAt)),
    changes: mergeEvents(base.changes, local.changes, remote.changes),
    ...(base.entryVersions || local.entryVersions || remote.entryVersions ? { entryVersions: mergeEntryVersions(
      new Set(mergedEntries.map((entry) => entry.id)), readEntryHistoryLimit(settings),
      withoutDropped(base.entryVersions, remote.entryVersions, local.entryVersions, versionIdentity, versionsKeptBy(remote)),
      withoutDropped(base.entryVersions, local.entryVersions, remote.entryVersions, versionIdentity, versionsKeptBy(local)),
    ) } : {}),
    ...(base.deletedEntries || local.deletedEntries || remote.deletedEntries ? { deletedEntries: mergeDeletedEntries(
      new Set(tombstones.keys()),
      withoutDropped(base.deletedEntries, remote.deletedEntries, local.deletedEntries, trashIdentity, trashKeptBy(remote)),
      withoutDropped(base.deletedEntries, local.deletedEntries, remote.deletedEntries, trashIdentity, trashKeptBy(local)),
    ) } : {}),
    settings,
  }
  return { document, conflicts, hasConflicts: conflicts.length > 0 }
}

interface KnownVersion { key: string; at: string; state: EntryMergeState }

/** Every version of one item a document still knows of: the current one, kept older ones and deletions. */
function knownVersions(document: VaultDocument, entryId: string): KnownVersion[] {
  const entryVersion = (entry: Omit<VaultEntry, 'lastUsedAt' | 'siteRotation'>, state: VaultEntry): KnownVersion => {
    const { lastUsedAt: _lastUsedAt, siteRotation: _siteRotation, ...content } = entry as VaultEntry
    return { key: JSON.stringify(stableValue(content)), at: entry.updatedAt, state: { kind: 'entry', entry: state } }
  }
  const deletion = (tombstone: Tombstone): KnownVersion =>
    ({ key: `deleted ${tombstone.deletedAt}`, at: tombstone.deletedAt, state: { kind: 'deleted', tombstone } })
  const current = documentState(document, entryId)
  return [
    ...(current.kind === 'entry' ? [entryVersion(current.entry, current.entry)] : []),
    ...(current.kind === 'deleted' ? [deletion(current.tombstone)] : []),
    ...[...(document.entryVersions ?? []), ...(document.deletedEntries ?? [])]
      .filter((item) => item.entryId === entryId && item.snapshot.id === entryId)
      .map(({ snapshot }) => entryVersion(snapshot, snapshot as VaultEntry)),
    ...document.changes.filter((event) => event.entryId === entryId && event.type === 'delete')
      .map((event) => deletion({ entryId, deletedAt: event.at, deletedByDeviceId: event.deviceId, baseRevision: 0 })),
  ]
}

/** The newest version both documents know of; 'absent' when none is left to compare with. */
function lastCommonState(local: VaultDocument, remote: VaultDocument, entryId: string): EntryMergeState {
  const localState = documentState(local, entryId), remoteState = documentState(remote, entryId)
  if (localState.kind === 'absent' || remoteState.kind === 'absent') return { kind: 'absent' }
  // Nothing to choose between: the same content, or deleted on both sides.
  if (localState.kind === 'deleted' && remoteState.kind === 'deleted') return remoteState
  if (localState.kind === 'entry' && remoteState.kind === 'entry' &&
      changedEntryFields(localState.entry, remoteState.entry).length === 0) return remoteState

  // The current version comes first in each list and is kept: unlike an older copy it carries every member.
  const known = new Map<string, KnownVersion>()
  for (const version of knownVersions(local, entryId)) if (!known.has(version.key)) known.set(version.key, version)
  let common: { version: KnownVersion; other: KnownVersion } | undefined
  for (const version of knownVersions(remote, entryId)) {
    const other = known.get(version.key)
    if (other && (!common || version.at > common.version.at)) common = { version, other }
  }
  if (!common) return { kind: 'absent' }
  const { version, other } = common
  if (version.state.kind !== 'entry') {
    if (localState.kind === 'deleted' && localState.tombstone.deletedAt === version.at) return localState
    return remoteState.kind === 'deleted' && remoteState.tombstone.deletedAt === version.at ? remoteState : version.state
  }
  if (version.state.entry === (remoteState.kind === 'entry' ? remoteState.entry : undefined)) {
    // Both show this very version, so only a member outside the kept history differs. That is no common ground.
    return other.state.kind === 'entry' && localState.kind === 'entry' && other.state.entry === localState.entry
      ? { kind: 'absent' } : remoteState
  }
  if (other.state.kind === 'entry' && localState.kind === 'entry' && other.state.entry === localState.entry) return localState
  // Kept versions leave the site rotation out. Equal on both sides means neither side changed it.
  const rotation = localState.kind === 'entry' && remoteState.kind === 'entry' &&
    valuesEqual(localState.entry.siteRotation, remoteState.entry.siteRotation) ? localState.entry.siteRotation : undefined
  return { kind: 'entry', entry: { ...version.state.entry, ...(rotation ? { siteRotation: rotation } : {}) } }
}

/**
 * Merges this device with a server that was put back from a backup. The last synchronized document
 * is newer than what the server holds now, so it is no common ancestor: against it everything written
 * since the backup would look removed by the server. Each item is compared with the newest version
 * both sides still know of instead. An item without one is a conflict and never decided silently.
 * `previous` is the last synchronized document of this device.
 */
export function mergeRestoredServerDocuments(previous: VaultDocument, local: VaultDocument, remote: VaultDocument): VaultMergeResult {
  if (previous.vaultId !== local.vaultId || previous.vaultId !== remote.vaultId ||
      previous.spaceId !== local.spaceId || previous.spaceId !== remote.spaceId) {
    throw new Error('Cannot merge documents from different vaults or spaces')
  }
  // A generated password the server no longer has was made after the backup, not removed there.
  const served = new Set(remote.settings.generatedPasswordHistory?.map((item) => item.id))
  const servedSearches = new Set(savedSearchRows(remote.settings).map(([id]) => id))
  const base: VaultDocument = { ...previous, entries: [], tombstones: [], changes: [], entryVersions: undefined, deletedEntries: undefined,
    settings: { generatedPasswordHistory: previous.settings.generatedPasswordHistory?.filter((item) => served.has(item.id)),
      savedSearches: savedSearchRows(previous.settings).filter(([id]) => servedSearches.has(id)).map(([, item]) => item),
      tagColors: Object.fromEntries(['personal', 'shared'].map((space) => {
        const served = plainRecord(plainRecord(remote.settings.tagColors)[space])
        return [space, Object.fromEntries(Object.entries(plainRecord(plainRecord(previous.settings.tagColors)[space]))
          .filter(([tag]) => Object.hasOwn(served, tag)))]
      })) } }
  for (const entryId of stateIds(local, remote)) {
    const state = lastCommonState(local, remote, entryId)
    if (state.kind === 'entry') base.entries.push(state.entry)
    if (state.kind === 'deleted') base.tombstones.push(state.tombstone)
  }
  // Emptied from the trash here after the backup: the same deletion without its content stays that way.
  const kept = new Set(local.deletedEntries?.map((item) => item.entryId))
  const emptied = new Set(local.tombstones.filter((item) => !kept.has(item.entryId)).map((item) => `${item.entryId} ${item.deletedAt}`))
  return mergeAgainstBase(base, local, remote.deletedEntries ? { ...remote,
    deletedEntries: remote.deletedEntries.filter((item) => !emptied.has(`${item.entryId} ${item.deletedAt}`)) } : remote)
}

/**
 * Settings used to be taken from `local` wholesale, which quietly dropped whatever the other
 * device had done. That is survivable for a preference and dangerous for a permission: a grant
 * revoked on the phone stayed alive on the desktop, because the desktop's copy simply won.
 *
 * The two lists that matter (`appGrants`, `appDeliveryLog`) are already written to be mergeable —
 * every record carries an id, and a revocation is a `revokedAt` headstone rather than a deletion
 * (§5.7). So the union is well defined, and one rule decides every collision:
 *
 * **a revocation always wins.** Whichever side revoked, the merged grant is revoked, at the
 * earlier of the two instants. Losing a revocation leaves someone holding access they were told
 * they had lost; losing a grant only means granting it again.
 *
 * Anything else in settings keeps the old behaviour (local wins) — those are preferences, and
 * inventing a merge rule for keys this module has never seen would be guessing.
 */
export function mergeSettings(local: VaultSettings, remote: VaultSettings): VaultSettings {
  return {
    ...remote,
    ...local,
    ...unionRecords('appGrants', local, remote),
    ...unionRecords('appDeliveryLog', local, remote),
    ...unionRecords('installHostPins', local, remote),
    ...unionRecords('installClientKeys', local, remote),
    // Per-item shares work the same way. If removal did not propagate, an item unshared on one device
    // would stay visible on the other, making unsharing meaningless, so this is required.
    ...unionRecords('itemShares', local, remote),
    ...unionRecords('useOnlyShares', local, remote),
    // File content is addressed by its SHA-256, so the same id always means the same bytes: the
    // union keeps what either device attached. The next save lets go of content nothing refers to.
    ...unionRecords('attachmentBlobs', local, remote),
    // User-defined templates carry updated/deleted instants. A deletion is a tombstone, not absence,
    // so an older shared-space copy cannot silently bring the template back.
    ...unionTemplateRecords(local, remote),
    // A preference two devices may both change: the later choice wins, not whichever side is local.
    ...mergeEntryHistoryLimitSettings(local, remote),
    // The personal activity log: both devices' rows, and the later clearing instant so a clear holds.
    ...unionActivityLog(local, remote),
  }
}

/**
 * Generated passwords of both devices. One may be the only copy of a password already entered on a
 * site, so a row made on the other device is kept; a row the common version had and one side no
 * longer has was removed there and stays removed.
 */
function mergeGeneratedPasswords(base: VaultSettings, local: VaultSettings, remote: VaultSettings): VaultSettings {
  if (!local.generatedPasswordHistory && !remote.generatedPasswordHistory) return {}
  const ids = (settings: VaultSettings) => new Set((settings.generatedPasswordHistory ?? []).map((item) => item.id))
  const before = ids(base), here = ids(local), there = ids(remote)
  const rows = new Map([...(remote.generatedPasswordHistory ?? []), ...(local.generatedPasswordHistory ?? [])].map((item) => [item.id, item]))
  return { generatedPasswordHistory: [...rows.values()]
    .filter((item) => !before.has(item.id) || (here.has(item.id) && there.has(item.id)))
    .sort((left, right) => right.generatedAt.localeCompare(left.generatedAt)) }
}

type Members = ReadonlyMap<string, unknown>

/** What each side changed since the common version; when both changed the same member, this device's choice. */
function mergeMembers(base: Members, local: Members, remote: Members): Map<string, unknown> {
  const order = valuesEqual([...local.keys()], [...base.keys()]) ? [...remote.keys(), ...local.keys()] : [...local.keys(), ...remote.keys()]
  const merged = new Map<string, unknown>()
  for (const key of new Set(order)) {
    const value = valuesEqual(local.get(key), base.get(key)) ? remote.get(key) : local.get(key)
    if (value !== undefined) merged.set(key, value)
  }
  return merged
}

const plainRecord = (value: unknown): Record<string, unknown> =>
  typeof value === 'object' && value !== null && !Array.isArray(value) ? value as Record<string, unknown> : {}

function savedSearchRows(settings: VaultSettings): [string, unknown][] {
  const list = Array.isArray(settings.savedSearches) ? settings.savedSearches as unknown[] : []
  return list.flatMap((item): [string, unknown][] => {
    const { id } = plainRecord(item)
    return typeof id === 'string' ? [[id, item]] : []
  })
}

/** Saved searches, tag colors and last uses: what either device added is kept, member by member. */
function mergePersonalLists(base: VaultSettings, local: VaultSettings, remote: VaultSettings): VaultSettings {
  const result: VaultSettings = {}
  const has = (key: string) => local[key] !== undefined || remote[key] !== undefined
  if (has('savedSearches')) {
    const searches = (settings: VaultSettings): Members => new Map(savedSearchRows(settings))
    result.savedSearches = [...mergeMembers(searches(base), searches(local), searches(remote)).values()]
  }
  if (has('tagColors')) {
    const colors = (settings: VaultSettings, space: string): Members => new Map(Object.entries(plainRecord(plainRecord(settings.tagColors)[space])))
    // fromEntries defines own properties, so a tag named "__proto__" stays a plain key.
    result.tagColors = Object.fromEntries(['personal', 'shared'].map((space) =>
      [space, Object.fromEntries(mergeMembers(colors(base, space), colors(local, space), colors(remote, space)))]))
  }
  if (has('recentUse')) {
    // A use is never taken back, so the later instant of each item stands.
    const uses = new Map(Object.entries(plainRecord(remote.recentUse)))
    for (const [id, at] of Object.entries(plainRecord(local.recentUse))) {
      if (!(Date.parse(String(uses.get(id))) > Date.parse(String(at)))) uses.set(id, at)
    }
    result.recentUse = Object.fromEntries(uses)
  }
  return result
}

const ACTIVITY_LOG_FIELD = 'activityLog'
const ACTIVITY_LOG_CLEARED_FIELD = 'activityLogClearedAt'
const ACTIVITY_LOG_MERGE_LIMIT = 2000

function activityClearedAt(settings: VaultSettings): number {
  const value = settings[ACTIVITY_LOG_CLEARED_FIELD]
  const parsed = typeof value === 'string' ? Date.parse(value) : NaN
  return Number.isFinite(parsed) ? parsed : -Infinity
}

/** Union by id, newest first, without rows at or before the later clearing instant (see features/vault/activityLog.ts). */
function unionActivityLog(local: VaultSettings, remote: VaultSettings): VaultSettings {
  const localRows = Array.isArray(local[ACTIVITY_LOG_FIELD]) ? local[ACTIVITY_LOG_FIELD] as unknown[] : null
  const remoteRows = Array.isArray(remote[ACTIVITY_LOG_FIELD]) ? remote[ACTIVITY_LOG_FIELD] as unknown[] : null
  const cleared = Math.max(activityClearedAt(local), activityClearedAt(remote))
  if (!localRows && !remoteRows && !Number.isFinite(cleared)) return {}
  const rows = new Map<string, Record<string, unknown>>()
  for (const item of [...(remoteRows ?? []), ...(localRows ?? [])]) {
    if (typeof item !== 'object' || item === null || Array.isArray(item)) continue
    const record = item as Record<string, unknown>
    if (typeof record.id !== 'string' || typeof record.at !== 'string') continue
    const at = Date.parse(record.at)
    if (!Number.isFinite(at) || at <= cleared) continue
    rows.set(record.id, record)
  }
  const sorted = [...rows.values()].sort((left, right) => String(right.at).localeCompare(String(left.at)))
  return {
    [ACTIVITY_LOG_FIELD]: sorted.slice(0, ACTIVITY_LOG_MERGE_LIMIT),
    ...(Number.isFinite(cleared) ? { [ACTIVITY_LOG_CLEARED_FIELD]: new Date(cleared).toISOString() } : {}),
  }
}

function unionTemplateRecords(local: VaultSettings, remote: VaultSettings): VaultSettings {
  const key = 'itemTemplates'
  const localList = Array.isArray(local[key]) ? local[key] as unknown[] : null
  const remoteList = Array.isArray(remote[key]) ? remote[key] as unknown[] : null
  if (!localList && !remoteList) return {}
  const records = new Map<string, Record<string, unknown>>()
  const order: string[] = []
  for (const item of [...(remoteList ?? []), ...(localList ?? [])]) {
    if (typeof item !== 'object' || item === null || Array.isArray(item)) continue
    const record = item as Record<string, unknown>
    if (typeof record.id !== 'string') continue
    const previous = records.get(record.id)
    if (!previous) { records.set(record.id, record); order.push(record.id); continue }
    const previousDeleted = typeof previous.deletedAt === 'string'
    const nextDeleted = typeof record.deletedAt === 'string'
    if (previousDeleted !== nextDeleted) records.set(record.id, previousDeleted ? previous : record)
    else {
      const previousAt = typeof previous.updatedAt === 'string' ? previous.updatedAt : ''
      const nextAt = typeof record.updatedAt === 'string' ? record.updatedAt : ''
      records.set(record.id, nextAt >= previousAt ? record : previous)
    }
  }
  return { [key]: order.map(id => records.get(id)) }
}

/** Union two id-keyed record lists, preferring the revoked (and earlier-revoked) side. */
function unionRecords(key: string, local: VaultSettings, remote: VaultSettings): VaultSettings {
  const localList = Array.isArray(local[key]) ? (local[key] as unknown[]) : null
  const remoteList = Array.isArray(remote[key]) ? (remote[key] as unknown[]) : null
  if (!localList && !remoteList) return {}
  const merged = new Map<string, Record<string, unknown>>()
  const order: string[] = []
  for (const item of [...(remoteList ?? []), ...(localList ?? [])]) {
    if (typeof item !== 'object' || item === null || Array.isArray(item)) continue
    const record = item as Record<string, unknown>
    const id = typeof record.id === 'string' ? record.id : null
    if (id === null) continue
    const seen = merged.get(id)
    if (!seen) { merged.set(id, record); order.push(id); continue }
    merged.set(id, pickRevoked(seen, record))
  }
  return { [key]: order.map((id) => merged.get(id)) }
}

/**
 * The revoked copy wins; if both revoked, the earlier instant wins. A record that carries no
 * `revokedAt` at all (the delivery log) falls through to the later `lastUsedAt`, so a use recorded
 * on one device is not erased by the other's older copy.
 */
function pickRevoked(a: Record<string, unknown>, b: Record<string, unknown>): Record<string, unknown> {
  const aRevoked = typeof a.revokedAt === 'string' ? a.revokedAt : null
  const bRevoked = typeof b.revokedAt === 'string' ? b.revokedAt : null
  if (aRevoked && bRevoked) return aRevoked <= bRevoked ? a : b
  if (aRevoked) return a
  if (bRevoked) return b
  const aUsed = typeof a.lastUsedAt === 'string' ? a.lastUsedAt : ''
  const bUsed = typeof b.lastUsedAt === 'string' ? b.lastUsedAt : ''
  return aUsed >= bUsed ? a : b
}

export function createTombstone(entry: VaultEntry, deletedAt: string, deletedByDeviceId: string): Tombstone {
  return { entryId: entry.id, deletedAt, deletedByDeviceId, baseRevision: entry.revision }
}

export function applyTombstone(document: VaultDocument, tombstone: Tombstone): VaultDocument {
  return {
    ...document,
    entries: document.entries.filter((entry) => entry.id !== tombstone.entryId),
    tombstones: [
      ...document.tombstones.filter((item) => item.entryId !== tombstone.entryId),
      tombstone,
    ],
  }
}
