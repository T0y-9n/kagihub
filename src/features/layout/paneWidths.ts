// Widths of the two outer columns of the main window (the space/tree column on the left and the
// detail column on the right). The list in the middle takes what is left. The person drags the two
// borders; the widths are kept in localStorage so the window opens the way it was left.

export interface PaneWidths { tree: number; detail: number }
export type PaneBorder = 'tree' | 'detail'

export const PANE_WIDTHS_KEY = 'key-vault-pane-widths-v1'

// Below these the column's own content (space switch, item names, detail fields) stops fitting.
export const PANE_LIMITS = { treeMin: 180, treeMax: 480, detailMin: 280, detailMax: 720, listMin: 260 } as const

function within(value: number, min: number, max: number): number {
  return Math.min(max, Math.max(min, Math.round(value)))
}

/** Puts both widths inside their limits and leaves the list at least `listMin` of `total`. */
export function clampPaneWidths(widths: PaneWidths, total: number): PaneWidths {
  let tree = within(widths.tree, PANE_LIMITS.treeMin, PANE_LIMITS.treeMax)
  let detail = within(widths.detail, PANE_LIMITS.detailMin, PANE_LIMITS.detailMax)
  // The list must stay usable: take the missing room from the detail first, then from the tree.
  let over = tree + detail + PANE_LIMITS.listMin - total
  if (over > 0) {
    const fromDetail = Math.min(over, detail - PANE_LIMITS.detailMin)
    detail -= fromDetail
    over -= fromDetail
  }
  if (over > 0) tree -= Math.min(over, tree - PANE_LIMITS.treeMin)
  return { tree, detail }
}

/**
 * Moves one border by `delta` pixels (positive = to the right). The left border widens the tree as it
 * moves right; the right border widens the detail as it moves left.
 */
export function resizePane(start: PaneWidths, border: PaneBorder, delta: number, total: number): PaneWidths {
  const next = border === 'tree' ? { ...start, tree: start.tree + delta } : { ...start, detail: start.detail - delta }
  return clampPaneWidths(next, total)
}

export function parsePaneWidths(raw: string | null): PaneWidths | null {
  if (!raw) return null
  try {
    const value = JSON.parse(raw) as Partial<PaneWidths>
    if (!Number.isFinite(value?.tree) || !Number.isFinite(value?.detail)) return null
    return { tree: Number(value.tree), detail: Number(value.detail) }
  } catch {
    return null
  }
}
