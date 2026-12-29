import type { SpaceKind } from '../../core/types'

/** A breach check is a snapshot: an entry can be merged or deleted while its result is still on screen. */
export function rowsStillThere<T extends { space: SpaceKind; id: string }>(rows: readonly T[] | undefined, entries: readonly { space: SpaceKind; id: string }[]): T[] {
  const present = new Set(entries.map((entry) => `${entry.space}/${entry.id}`))
  return (rows ?? []).filter((row) => present.has(`${row.space}/${row.id}`))
}
