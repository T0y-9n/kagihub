/**
 * How long the personal trash keeps deleted items (KeePassXC's recycle bin settings).
 * The choice lives in the encrypted settings of the personal document and applies only to the
 * personal space: the shared trash keeps its fixed 30 days, so one member's preference never
 * removes what the other members could still restore.
 */
import type { VaultSettings } from '../../core'
import type { SpaceKind } from './types'
import { t } from '../../i18n/translate'

export type TrashRetention = 7 | 30 | 90 | 365 | 'never'

export const TRASH_RETENTION_CHOICES: readonly TrashRetention[] = [7, 30, 90, 365, 'never']
export const DEFAULT_TRASH_RETENTION: TrashRetention = 30
/** The shared space always uses the default. */
export const SHARED_TRASH_RETENTION: TrashRetention = DEFAULT_TRASH_RETENTION
export const TRASH_RETENTION_SETTING = 'trashRetentionDays'

const DAY_MS = 24 * 60 * 60 * 1000

export function trashRetentionLabel(retention: TrashRetention): string {
  return retention === 'never' ? t('消さない') : retention === 365 ? t('1年') : t('{retention}日', { retention })
}

/** The stored choice, or the default when nothing (or something unknown) is stored. */
export function trashRetentionFromSettings(settings: VaultSettings | undefined): TrashRetention {
  const value = settings?.[TRASH_RETENTION_SETTING]
  return TRASH_RETENTION_CHOICES.find(choice => choice === value) ?? DEFAULT_TRASH_RETENTION
}

export function trashRetentionSettings(retention: TrashRetention): VaultSettings {
  return { [TRASH_RETENTION_SETTING]: retention }
}

/** The restore promise shown before deleting: matches what the trash really keeps. */
export function trashRestoreNotice(retention: TrashRetention): string {
  return retention === 'never'
    ? t('消した項目は「最近削除した項目」から元に戻せます。')
    : t('消した項目は「最近削除した項目」から{trashRetentionLabel}以内なら元に戻せます。', { trashRetentionLabel: trashRetentionLabel(retention) })
}

/** True while an item deleted at `deletedAt` is still inside the retention (the boundary day is kept). */
export function deletedEntryKept(deletedAt: string, retention: TrashRetention, now: Date | string): boolean {
  if (retention === 'never') return true
  const cutoff = new Date(now).getTime() - retention * DAY_MS
  return Date.parse(deletedAt) >= cutoff
}

/**
 * How many personal deletions a change to `retention` removes on the next save. A deleted folder
 * counts once (only rows that are their own deletion root), matching what the trash window lists.
 */
export function countPurgedByRetention(
  rows: readonly { space: SpaceKind; entryId: string; rootEntryId: string; deletedAt: string }[],
  retention: TrashRetention,
  now: Date | string,
): number {
  return rows.filter(row => row.space === 'personal' && row.entryId === row.rootEntryId
    && !deletedEntryKept(row.deletedAt, retention, now)).length
}
