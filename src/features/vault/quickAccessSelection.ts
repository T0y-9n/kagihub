export function moveQuickAccessSelection(current: number, direction: -1 | 1, rowCount: number): number {
  return rowCount ? (current + rowCount + direction) % rowCount : 0
}
