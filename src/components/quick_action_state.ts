import { t } from '../i18n/translate'

export function isBulkSelectionEscape(key: string, selectedCount: number): boolean {
  return key === 'Escape' && selectedCount > 1
}

export function quickActionsLabel(selectedCount: number): string {
  return selectedCount > 1 ? t('選択中の項目の一括操作') : t('その他の操作')
}
