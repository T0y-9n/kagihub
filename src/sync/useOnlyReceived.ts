import { getLocale } from '../i18n/translate.ts'
import type { ReceivedUseOnlyRow } from './useOnlySync'

/** What the recipient sees: shares still in force, by title. A revoked share is gone from their list. */
export function visibleReceivedUseOnly(rows: readonly ReceivedUseOnlyRow[]): ReceivedUseOnlyRow[] {
  return rows.filter((row) => row.share.revoked_at === null)
    .sort((a, b) => a.catalog.display_title.localeCompare(b.catalog.display_title, getLocale()))
}
