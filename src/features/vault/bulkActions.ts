import { applyChanges, parseProposal, PROPOSAL_VERSION, reviewChanges, type OrganizeChange } from './organize'
import type { SpaceKind, VaultEntry } from './types'
import { t } from '../../i18n/translate.ts'

export type BulkOrganizeAction =
  | { type: 'move'; parentId: string | null }
  | { type: 'add-tag'; tag: string }
  | { type: 'remove-tag'; tag: string }

export interface BulkActionResult {
  entries: VaultEntry[]
  changed: number
  rejected: { id: string; reason: string }[]
}

function checkedTags(tag: string): string[] {
  const { changes: [change] } = parseProposal(JSON.stringify({ version: PROPOSAL_VERSION, space: 'personal',
    changes: [{ op: 'set-tags', id: 'selected', tags: [tag], reason: 'bulk' }] }))
  return change?.op === 'set-tags' ? change.tags : []
}

/** Move and tag edits use the same validation and write path as an accepted organize proposal. */
export function applyBulkOrganize(
  entries: VaultEntry[],
  selectedIds: ReadonlySet<string>,
  space: SpaceKind,
  action: BulkOrganizeAction,
  now: string,
): BulkActionResult {
  const scoped = entries.filter(entry => entry.space === space)
  const selected = scoped.filter(entry => selectedIds.has(entry.id))
  if (selected.length === 0) return { entries, changed: 0, rejected: [] }
  // Only the tag being added has to meet organize.ts's rules: tags an import left on an item may be longer or
  // more numerous, and they must not stop the whole selection.
  const [newTag] = action.type === 'add-tag' ? checkedTags(action.tag) : []
  // Folders carry no tags of their own, and an item that already has the tag does not change: neither is counted.
  const targets = action.type === 'add-tag' ? selected.filter(entry => entry.kind !== 'group' && !entry.tags.includes(newTag!))
    : action.type === 'remove-tag' ? selected.filter(entry => entry.tags.includes(action.tag.trim())) : selected
  if (targets.length === 0) return { entries, changed: 0, rejected: [] }
  const changes: OrganizeChange[] = targets.map(entry => {
    if (action.type === 'move') return { op: 'move', id: entry.id, parentId: action.parentId, reason: t('選択した項目をまとめて移動') }
    const tag = action.tag.trim()
    const tags = action.type === 'add-tag'
      ? [...entry.tags.filter(current => current !== tag), ...(newTag ? [newTag] : [])]
      : entry.tags.filter(current => current !== tag)
    return { op: 'set-tags', id: entry.id, tags, reason: action.type === 'add-tag' ? t('選択した項目へタグを追加') : t('選択した項目からタグを削除') }
  })

  const reviewed = reviewChanges(scoped, { version: PROPOSAL_VERSION, space, changes })
  const accepted = new Set(reviewed.filter(item => !item.problem).map(item => item.key))
  const applied = applyChanges(scoped, reviewed, accepted, now)
  const changedById = new Map(applied.entries.map(entry => [entry.id, entry]))
  return {
    entries: entries.map(entry => entry.space === space ? changedById.get(entry.id) ?? entry : entry),
    changed: applied.applied,
    rejected: reviewed.filter(item => item.problem).map(item => ({ id: item.change.id, reason: item.problem! })),
  }
}

/** Favorite is not an organize proposal operation, but it still writes one immutable vault snapshot. */
export function applyBulkFavorite(
  entries: VaultEntry[],
  selectedIds: ReadonlySet<string>,
  space: SpaceKind,
  favorite: boolean,
  now: string,
): BulkActionResult {
  let changed = 0
  const next = entries.map(entry => {
    if (entry.space !== space || !selectedIds.has(entry.id) || entry.favorite === favorite) return entry
    // The favorites list shows items only, so a mark on a folder would be stored where nobody sees it.
    if (favorite && entry.kind === 'group') return entry
    changed += 1
    return { ...entry, favorite, updatedAt: now }
  })
  return { entries: changed ? next : entries, changed, rejected: [] }
}

/** Archive or restore the selected items; groups stay put, the same as the single-item archive button. */
export function applyBulkArchive(
  entries: VaultEntry[],
  selectedIds: ReadonlySet<string>,
  space: SpaceKind,
  archived: boolean,
  now: string,
): BulkActionResult {
  let changed = 0
  const rejected: BulkActionResult['rejected'] = []
  const next = entries.map(entry => {
    if (entry.space !== space || !selectedIds.has(entry.id)) return entry
    if (entry.kind === 'group') { rejected.push({ id: entry.id, reason: t('グループはアーカイブできません') }); return entry }
    if (Boolean(entry.archived) === archived) return entry
    changed += 1
    return { ...entry, archived, updatedAt: now }
  })
  return { entries: changed ? next : entries, changed, rejected }
}
