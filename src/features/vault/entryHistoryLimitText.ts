import type { EntryHistoryLimit } from '../../core/entryHistoryLimit'
import { t } from '../../i18n/translate'
import type { SpaceKind } from './types'

export const historySpaceLabel = (space: SpaceKind) => space === 'shared' ? t('共有') : t('個人')

/** The limit as words: "Unlimited" or "20 items". */
export const entryHistoryLimitText = (limit: EntryHistoryLimit) => limit === null ? t('無制限') : t('{limit}件', { limit })

/** Confirmation shown before trimming: the space, the limit and the count, never a value. */
export function entryHistoryTrimConfirmText(space: SpaceKind, count: number, limit: EntryHistoryLimit): string {
  return t('{space}の項目で、残す件数（{limit}）を超えた古い版 {count} 件を消します。消した版は戻せません。',
    { space: historySpaceLabel(space), limit: entryHistoryLimitText(limit), count })
}
