import type { VaultEntry } from './types'
import { DEFAULT_TRASH_RETENTION, trashRestoreNotice, type TrashRetention } from './trashRetention'
import { t, tKey } from '../../i18n/translate'

export const pendingDeletionNotice = tKey('サイトの変更が保留中です。対象の項目で採用または破棄を確認してから削除してください。')

export type DeletionPlan = { status: 'missing' | 'pending-rotation' } |
  { status: 'ready'; count: number; remaining: VaultEntry[] }

export function planEntryDeletion(entries: VaultEntry[], target: Pick<VaultEntry, 'space' | 'id'>): DeletionPlan {
  const scoped = entries.filter(entry => entry.space === target.space)
  const root = scoped.find(entry => entry.id === target.id)
  if (!root) return { status: 'missing' }

  const children = new Map<string, VaultEntry[]>()
  for (const entry of scoped) {
    if (entry.parentId === null) continue
    const siblings = children.get(entry.parentId)
    if (siblings) siblings.push(entry)
    else children.set(entry.parentId, [entry])
  }
  const removed = new Set<string>(), stack = [root]
  while (stack.length) {
    const entry = stack.pop()!
    if (removed.has(entry.id)) continue
    if (entry.siteRotation) return { status: 'pending-rotation' }
    removed.add(entry.id)
    for (const child of children.get(entry.id) ?? []) stack.push(child)
  }
  return { status: 'ready', count: removed.size, remaining: entries.filter(entry => entry.space !== target.space || !removed.has(entry.id)) }
}

/** Combine existing single-entry plans, skipping descendants already covered by a selected parent. */
export function planEntriesDeletion(entries: VaultEntry[], targets: readonly Pick<VaultEntry, 'space' | 'id'>[]): DeletionPlan {
  let remaining = entries
  const seen = new Set<string>()
  for (const target of targets) {
    const key = `${target.space}\0${target.id}`
    if (seen.has(key)) continue
    seen.add(key)
    const existed = entries.some(entry => entry.space === target.space && entry.id === target.id)
    if (!existed) return { status: 'missing' }
    if (!remaining.some(entry => entry.space === target.space && entry.id === target.id)) continue
    const plan = planEntryDeletion(remaining, target)
    if (plan.status !== 'ready') return plan
    remaining = plan.remaining
  }
  return { status: 'ready', count: entries.length - remaining.length, remaining }
}

/** Reports where a bulk deletion went and how long those items can be restored. */
export function bulkDeletionNotice(count: number, elsewhereNote: string, retention: TrashRetention = DEFAULT_TRASH_RETENTION): string {
  return t('{count}件をごみ箱へ移しました。\n{trashRestoreNotice}{elsewhereNote}', { count, trashRestoreNotice: trashRestoreNotice(retention), elsewhereNote })
}
