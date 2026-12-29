/**
 * What is selected, and what the detail pane is therefore showing.
 *
 * These were two independent assignments written twice - once for the tree, once for the list -
 * and they disagreed: choosing a folder in the tree moved the tree cursor but left the detail
 * pane on whatever was open before. Every action that reads the detail pane then acted on the
 * wrong entry, delete included: the confirmation named the previous entry, and the folder itself
 * could not be deleted at all. One rule, in one place, is what keeps the panes honest.
 */

import type { EntryKind, SpaceKind } from './types'

export type { EntryKind }
export type MobileView = 'tree' | 'list' | 'detail' | 'menu'

export interface PaneSelection {
  /** The tree cursor: which folder the list is showing the contents of. */
  selectedId: string | null
  /** What the detail pane shows, and therefore what edit and delete act on. */
  detailId: string | null
  /** Which pane comes to the front on a narrow screen. */
  mobileView: MobileView
}

export interface ListSelectionState {
  ids: string[]
  anchorId: string | null
}

export interface ListSelectionModifiers {
  toggle: boolean
  range: boolean
}

/** Keep selection aligned with the rows that still exist in the current list. */
export function reconcileListSelection(
  state: ListSelectionState,
  visibleIds: readonly string[],
): ListSelectionState {
  const selected = new Set(state.ids)
  const ids = visibleIds.filter(id => selected.has(id))
  const anchorId = state.anchorId && ids.includes(state.anchorId) ? state.anchorId : ids[0] ?? null
  const unchanged = anchorId === state.anchorId
    && ids.length === state.ids.length
    && ids.every((id, index) => id === state.ids[index])
  return unchanged ? state : { ids, anchorId }
}

/**
 * Update the ordered list selection without coupling it to React or pointer events. The order is
 * always the current visible order, which makes Shift selection match what the person sees.
 */
export function updateListSelection(
  state: ListSelectionState,
  visibleIds: readonly string[],
  id: string,
  modifiers: ListSelectionModifiers,
): ListSelectionState {
  if (!visibleIds.includes(id)) return state
  if (modifiers.range) {
    const anchorId = state.anchorId && visibleIds.includes(state.anchorId) ? state.anchorId : id
    const start = visibleIds.indexOf(anchorId)
    const end = visibleIds.indexOf(id)
    const range = visibleIds.slice(Math.min(start, end), Math.max(start, end) + 1)
    const ids = modifiers.toggle
      ? visibleIds.filter(visibleId => state.ids.includes(visibleId) || range.includes(visibleId))
      : range
    return { ids, anchorId }
  }
  if (!modifiers.toggle) return { ids: [id], anchorId: id }

  const selected = new Set(state.ids)
  if (selected.has(id)) selected.delete(id)
  else selected.add(id)
  const ids = visibleIds.filter(visibleId => selected.has(visibleId))
  const anchorId = selected.has(id) ? id : state.anchorId === id ? ids.at(-1) ?? null : state.anchorId
  return { ids, anchorId }
}

/**
 * Choosing a node in the tree. A folder becomes both the tree cursor and the subject of the
 * detail pane; a login is opened as before.
 */
export function selectionAfterTreeChoice(id: string, kind: EntryKind | undefined): PaneSelection {
  // Non-login items open like a login; only a folder (or an unknown id) shows its list.
  if (kind !== undefined && kind !== 'group') return { selectedId: id, detailId: id, mobileView: 'detail' }
  return { selectedId: id, detailId: id, mobileView: 'list' }
}

/**
 * Choosing a row in the list. A folder is stepped into (it becomes the tree cursor too); a login
 * only changes the detail pane, leaving the tree where it is.
 */
export function selectionAfterListChoice(
  id: string,
  kind: EntryKind | undefined,
  selectedId: string | null,
): PaneSelection {
  if (kind === 'group') return { selectedId: id, detailId: id, mobileView: 'list' }
  return { selectedId, detailId: id, mobileView: 'detail' }
}

/**
 * After the open item is archived or restored. The item leaves the list the person is looking at,
 * so only the detail pane closes; the view does not jump to the other list, as in 1Password.
 */
export function selectionAfterArchiveToggle(
  current: PaneSelection,
  movedId: string,
  movedParentId: string | null,
): PaneSelection {
  return {
    selectedId: current.selectedId === movedId ? movedParentId : current.selectedId,
    detailId: current.detailId === movedId ? null : current.detailId,
    mobileView: 'list',
  }
}

export function selectionAfterDuplicateMerge(
  current: PaneSelection,
  currentSpace: SpaceKind,
  mergedSpace: SpaceKind,
  keeperId: string,
  keeperParentId: string | null,
  removedIds: readonly string[],
): PaneSelection {
  if (currentSpace !== mergedSpace) return current
  const removed = new Set(removedIds)
  return {
    ...current,
    detailId: current.detailId && removed.has(current.detailId) ? keeperId : current.detailId,
    selectedId: current.selectedId && removed.has(current.selectedId) ? (keeperParentId ?? keeperId) : current.selectedId,
  }
}
