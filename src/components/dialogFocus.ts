export function dialogFocusLoopTarget(activeIndex: number, count: number, backwards: boolean): number | null {
  if (count <= 0) return null
  if (activeIndex < 0) return backwards ? count - 1 : 0
  if (backwards && activeIndex === 0) return count - 1
  if (!backwards && activeIndex === count - 1) return 0
  return null
}

/**
 * Escape closes a dialog only when that dialog is the one on top. `open` lists the open modal dialogs in
 * document order, so a dialog opened over another (generator history, generator profiles) comes later.
 */
export function escapeClosesThisDialog(
  event: { key: string; defaultPrevented: boolean },
  own: unknown,
  open: readonly unknown[],
): boolean {
  return event.key === 'Escape' && !event.defaultPrevented && own != null && open.length > 0 && open[open.length - 1] === own
}
