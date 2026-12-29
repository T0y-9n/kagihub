import { renderToStaticMarkup } from 'react-dom/server'
import { describe, expect, it } from 'vitest'
import { SyncConflictDialog } from './SyncConflictDialog'
import { formatSyncChangedField, formatSyncConflictReason, hasAllSyncConflictChoices } from './syncConflictPresentation'
import type { VaultSyncConflictDescriptor } from '../sync/vaultSync'

const conflicts: VaultSyncConflictDescriptor[] = [{
  space: 'shared', entryId: 'entry-1', fullPath: '共有 / 顧客A / 管理画面',
  reason: 'concurrent-update', changedFields: ['title', 'fields.password'],
}]

describe('SyncConflictDialog', () => {
  it('shows the full path, reason and safe Japanese field names', () => {
    const html = renderToStaticMarkup(<SyncConflictDialog conflicts={conflicts} onResolve={async () => undefined} onClose={() => undefined} />)
    expect(html).toContain('共有 / 顧客A / 管理画面')
    expect(html).toContain('同じ項目を両方の端末で変更')
    expect(html).toContain('サービス名')
    expect(html).toContain('ID・パスワードなどの入力項目')
    expect(html).toContain('disabled=""')
  })

  it('requires one local or remote choice for every entry', () => {
    expect(hasAllSyncConflictChoices(conflicts, {})).toBe(false)
    expect(hasAllSyncConflictChoices(conflicts, { 'entry-1': 'local' })).toBe(true)
    expect(formatSyncConflictReason('delete-update')).toContain('削除')
    expect(formatSyncChangedField('parentId')).toBe('所属先')
  })

  it('explains the whole-Space fallback when a legacy sync base is unavailable', () => {
    const wholeSpace: VaultSyncConflictDescriptor[] = [{
      space: 'personal', entryId: '*', fullPath: '個人', reason: 'concurrent-update', changedFields: ['baseSnapshot'],
    }]
    const html = renderToStaticMarkup(<SyncConflictDialog conflicts={wholeSpace} onResolve={async () => undefined} onClose={() => undefined} />)
    expect(html).toContain('安全な基準版がないため、自動統合できません')
    expect(html).toContain('領域全体のどちらを残すか')
    expect(hasAllSyncConflictChoices(wholeSpace, { '*': 'remote' })).toBe(true)
  })
})
