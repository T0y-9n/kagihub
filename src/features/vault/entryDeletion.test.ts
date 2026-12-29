import { expect, it } from 'vitest'
import { planEntriesDeletion, planEntryDeletion } from './entryDeletion'
import { beginSiteRotation, finishSiteRotation } from './siteRotation'
import type { VaultEntry } from './types'

function row(id: string, parentId: string | null, kind: VaultEntry['kind']): VaultEntry {
  return { id, parentId, kind, title: '試験用', url: 'https://rotation.test', space: 'personal', environment: 'local',
    description: '', ownerLabel: '', tags: [], favorite: false, updatedAt: new Date().toISOString(),
    fields: kind === 'login' ? [{ id: 'pw', label: 'パスワード', purpose: 'password', value: crypto.randomUUID(), sensitive: true, autofill: true }] : [] }
}
it('保留中の本人・親・祖先のどの削除要求にも、保存できる削除結果を返さない', () => {
  const root = row('root', null, 'group'), folder = row('folder', root.id, 'group')
  const original = row('item', folder.id, 'login')
  const pending = beginSiteRotation(original, 'password')
  for (const target of [root, folder, pending]) expect(planEntryDeletion([root, folder, pending], target).status).toBe('pending-rotation')
  const recovered = finishSiteRotation(pending, pending.siteRotation!.id, 'confirmed-old')
  const ready = planEntryDeletion([root, folder, recovered], root)
  expect(ready.status === 'ready' && ready.remaining.length === 0 && ready.count === 3).toBe(true)
})
it('削除は指定した金庫の配下だけに限り、別の金庫の同じIDと保留を保護する', () => {
  const root = row('root', null, 'group'), original = row('item', root.id, 'login')
  const personal = beginSiteRotation(original, 'password')
  const shared = [root, original].map(item => ({ ...item, space: 'shared' as const }))
  const plan = planEntryDeletion([root, personal, ...shared], shared[0]!)
  expect(plan.status === 'ready' && plan.count === 2 && plan.remaining.length === 2 && plan.remaining.includes(personal)).toBe(true)
})
it('複数の親子を選んでも配下を二重に数えず、一つの削除計画にする', () => {
  const root = row('root', null, 'group'), child = row('child', root.id, 'login'), other = row('other', null, 'login')
  const plan = planEntriesDeletion([root, child, other], [root, child, other])
  expect(plan.status === 'ready' && plan.count === 3 && plan.remaining.length === 0).toBe(true)
})
it('まとめてごみ箱に移した知らせは、ごみ箱から30日以内なら戻せると言い、戻せないとは言わない', async () => {
  const { bulkDeletionNotice } = await import('./entryDeletion')
  const message = bulkDeletionNotice(3, '')
  expect(message).toContain('3件をごみ箱へ移しました。')
  expect(message).toContain('「最近削除した項目」から30日以内なら元に戻せます')
  expect(message).not.toContain('元に戻せません')
})

it('promises the restore window the person chose for the personal trash', async () => {
  const { bulkDeletionNotice } = await import('./entryDeletion')
  const week = bulkDeletionNotice(2, '', 7)
  expect(week).toContain('7日以内なら元に戻せます')
  expect(week).not.toContain('30日')
  const kept = bulkDeletionNotice(2, '', 'never')
  expect(kept).toContain('「最近削除した項目」から元に戻せます')
  expect(kept).not.toMatch(/\d+日以内/)
  expect(bulkDeletionNotice(2, '', 365)).toContain('1年以内なら元に戻せます')
})
