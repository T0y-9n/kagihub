import { entryLastUsedAt, type RecentUseMap } from './recentUse'
import type { VaultEntry } from './types'
import { tKey } from '../../i18n/translate'

export type EntrySort = 'title' | 'updated' | 'created' | 'used'

export const ENTRY_SORT_OPTIONS: readonly { value: EntrySort; label: string }[] = [
  { value: 'title', label: tKey('名前') },
  { value: 'updated', label: tKey('更新日') },
  { value: 'created', label: tKey('作成日') },
  { value: 'used', label: tKey('最近使った順') },
]

const STORAGE_KEY = 'key-vault:entry-sort'
const titleCollator = new Intl.Collator('ja', { sensitivity: 'base' })

function byTitleThenId(left: VaultEntry, right: VaultEntry): number {
  return titleCollator.compare(left.title, right.title) || left.id.localeCompare(right.id)
}

/** `recentUse` is the personal last-use map; the 'used' order takes the later of it and the item's own field. */
export function sortEntries(entries: readonly VaultEntry[], order: EntrySort, recentUse?: RecentUseMap): VaultEntry[] {
  return [...entries].sort((left, right) => {
    // Groups first, as folders are in KeePass and Explorer, whatever the order inside each.
    const groupFirst = Number(right.kind === 'group') - Number(left.kind === 'group')
    if (groupFirst) return groupFirst
    if (order === 'title') return byTitleThenId(left, right)
    const leftValue = order === 'updated' ? left.updatedAt : order === 'created' ? left.createdAt ?? left.updatedAt : entryLastUsedAt(left, recentUse) ?? ''
    const rightValue = order === 'updated' ? right.updatedAt : order === 'created' ? right.createdAt ?? right.updatedAt : entryLastUsedAt(right, recentUse) ?? ''
    return rightValue.localeCompare(leftValue) || byTitleThenId(left, right)
  })
}

export function readEntrySort(storage: Pick<Storage, 'getItem'> = localStorage): EntrySort {
  const value = storage.getItem(STORAGE_KEY)
  return ENTRY_SORT_OPTIONS.some(option => option.value === value) ? value as EntrySort : 'title'
}

export function saveEntrySort(value: EntrySort, storage: Pick<Storage, 'setItem'> = localStorage): void {
  storage.setItem(STORAGE_KEY, value)
}
