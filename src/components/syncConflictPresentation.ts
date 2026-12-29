import type { VaultSyncConflictChoice, VaultSyncConflictDescriptor } from '../sync/vaultSync'
import { t } from '../i18n/translate.ts'

export function formatSyncConflictReason(reason: VaultSyncConflictDescriptor['reason']): string {
  if (reason === 'delete-update') return t('一方で削除、もう一方で変更')
  if (reason === 'invalid-tree') return t('所属先の組み合わせが循環')
  return t('同じ項目を両方の端末で変更')
}

export function formatSyncChangedField(field: string): string {
  if (field === 'title') return t('サービス名')
  if (field === 'parentId') return t('所属先')
  if (field === 'description') return t('メモ')
  if (field === 'url' || field.startsWith('urls')) return 'URL'
  if (field === 'tags') return t('タグ')
  if (field === 'favorite') return t('お気に入り')
  if (field === 'environment') return t('環境')
  if (field === 'ownerLabel') return t('担当')
  if (field === 'kind') return t('項目の種類')
  if (field === 'entry' || field === 'baseSnapshot') return t('項目全体')
  if (field === 'fields' || field.startsWith('fields.')) return t('ID・パスワードなどの入力項目')
  return field
}

export function hasAllSyncConflictChoices(conflicts: VaultSyncConflictDescriptor[], choices: Record<string, VaultSyncConflictChoice>): boolean {
  return conflicts.length > 0 && conflicts.every((conflict) => choices[conflict.entryId] === 'local' || choices[conflict.entryId] === 'remote')
}
