import type { ReviewItem } from '../features/vault/organize'

/** "Select all" leaves out URL changes: accepting one unread would send a password to another site. */
export function keysToSelectAtOnce(items: readonly ReviewItem[]): string[] {
  return items.filter((item) => !item.problem && item.change.op !== 'note' && item.change.op !== 'set-url').map((item) => item.key)
}
