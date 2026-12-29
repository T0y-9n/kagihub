// §25.10.14 use_only on the browser. The PWA only carries: it fetches the catalog, the current revision and the
// capsule sealed to the extension's fill key, and hands them to the extension. It cannot open the capsule.
import type { VaultSession } from '../storage/vaultPersistence'
import { visibleReceivedUseOnly } from './useOnlyReceived'
import { getUseOnlyFillCapsule, getUseOnlyFillStatus, listReceivedUseOnly, type ReceivedUseOnlyRow } from './useOnlySync'

export interface UseOnlyBrowserItem {
  catalog: {
    share_id: string
    entry_ref: string
    display_title: string
    category_path: string
    allowed_origins: string[]
    usable: boolean
  }
  revision: number
  capsule: unknown
}

/** One row for the extension, or null when it must not be offered (revoked, unusable, not OK, no revision, no capsule). */
export function browserFillItem(
  row: ReceivedUseOnlyRow,
  status: { result_code: string; revision?: number },
  capsule: unknown,
): UseOnlyBrowserItem | null {
  if (row.share.revoked_at !== null || !row.catalog.usable) return null
  if (status.result_code !== 'OK' || !Number.isSafeInteger(status.revision)) return null
  if (status.revision !== row.catalog.revision) return null
  if (!capsule || typeof capsule !== 'object') return null
  const { share_id, entry_ref, display_title, category_path, allowed_origins, usable } = row.catalog
  return {
    catalog: { share_id, entry_ref, display_title, category_path, allowed_origins: [...allowed_origins], usable },
    revision: status.revision as number,
    capsule,
  }
}

/** Everything this device can fill right now. A row whose status or capsule cannot be fetched is left out. */
export async function collectUseOnlyBrowserItems(session: VaultSession): Promise<UseOnlyBrowserItem[]> {
  const rows = visibleReceivedUseOnly(await listReceivedUseOnly(session)).filter((row) => row.catalog.usable)
  const items: UseOnlyBrowserItem[] = []
  for (const row of rows) {
    const status = await getUseOnlyFillStatus(session, row.share.share_id, row.catalog.entry_ref).catch(() => null)
    if (!status || status.result_code !== 'OK') continue
    const capsule = await getUseOnlyFillCapsule(session, row.share.share_id, row.catalog.entry_ref).catch(() => null)
    const item = browserFillItem(row, status, capsule)
    if (item) items.push(item)
  }
  return items
}
