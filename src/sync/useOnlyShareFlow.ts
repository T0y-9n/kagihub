// Owner-side use_only share: make the share, seal one capsule per recipient device, keep the ledger in the
// personal vault first (so a failed publish can be retried), then publish. No value leaves in the clear.
import type { UseOnlyShareRecipient } from '../components/UseOnlyShareDialog'
import {
  catalogAfterRevoke,
  createUseOnlyShare,
  ledgerFromCreated,
  revokeUseOnlyShare,
  toUseOnlyLedgerSettings,
  type UseOnlyCatalogDraft,
  type UseOnlyLedgerRecord,
  type UseOnlyScopeKind,
} from '../core/useOnlySharing'
import type { VaultEntry } from '../features/vault/types'
import { saveLocalVault, type VaultSession } from '../storage/vaultPersistence'
import type { OwnerManagedUser } from './ownerRecovery'
import { followAndPersistLiveUseOnlyShares, markCurrentUseOnlyProjection, sealUseOnlyCatalogCapsules, sealUseOnlyCatalogForDevices } from './useOnlyProjection'
import {
  listRecipientFillKeys,
  hasMatchingLegacyUseOnlyCatalog,
  migrateUseOnlyCatalog,
  publishUseOnlyShare,
  readOwnedUseOnlyLedger,
  revokePublishedUseOnlyShare,
  type RecipientFillKey,
} from './useOnlySync'
import { t } from '../i18n/translate.ts'

export interface UseOnlyShareRequest {
  recipientUserId: string
  scopeKind: UseOnlyScopeKind
  scopeRootId: string
  drafts: UseOnlyCatalogDraft[]
}

/** The recipient has no device that can open a capsule yet, so there is nothing to seal for. */
export class UseOnlyNoFillKeyError extends Error {
  constructor() {
    super(t('登録待ち。相手の端末の照合が済むまで、自動入力専用の共有は保留されます。'))
    this.name = 'UseOnlyNoFillKeyError'
  }
}

/** Staff who can receive a share: active, and not the Owner themself. */
export function useOnlyRecipients(users: readonly OwnerManagedUser[], selfUserId: string): UseOnlyShareRecipient[] {
  return users.filter((user) => user.status === 'active' && user.id !== selfUserId)
    .map((user) => ({ id: user.id, label: user.displayName }))
}

export async function prepareUseOnlyPublication(input: {
  ownerUserId: string
  entries: readonly VaultEntry[]
  keys: readonly RecipientFillKey[]
  request: UseOnlyShareRequest
  now?: string
}): Promise<{ record: UseOnlyLedgerRecord; capsules: Record<string, unknown>[] }> {
  if (input.keys.length === 0) throw new UseOnlyNoFillKeyError()
  const now = input.now ?? new Date().toISOString()
  const created = createUseOnlyShare({
    owner_user_id: input.ownerUserId,
    recipient_user_id: input.request.recipientUserId,
    scope_kind: input.request.scopeKind,
    scope_root_id: input.request.scopeRootId,
    created_at: now,
    entries: input.request.drafts,
    keys: [],
  })
  const capsules = await sealCapsules(ledgerFromCreated(created, now), input.entries, input.keys)
  const record = await markCurrentUseOnlyProjection({
    record: { ...ledgerFromCreated(created, now), publishState: 'pending' },
    drafts: input.request.drafts,
    entries: input.entries,
    keys: input.keys,
  })
  return { record, capsules }
}

function sealCapsules(record: UseOnlyLedgerRecord, entries: readonly VaultEntry[], keys: readonly RecipientFillKey[]) {
  return sealUseOnlyCatalogCapsules({
    shareId: record.share.share_id,
    catalogs: record.catalog.filter((row) => row.usable),
    bindings: record.bindings,
    entries,
    keys,
    capsuleRevision: record.share.revision,
  })
}

async function saveLedger(entries: VaultEntry[], session: VaultSession, records: UseOnlyLedgerRecord[]) {
  return saveLocalVault(entries, session, undefined, toUseOnlyLedgerSettings(records))
}

function replace(records: readonly UseOnlyLedgerRecord[], next: UseOnlyLedgerRecord): UseOnlyLedgerRecord[] {
  return records.map((record) => record.id === next.id ? next : record)
}

/** `entries` is the whole vault (it is what gets saved); `sourceEntries` is the space the Owner picked from, so an
 * entry id that also exists in another space cannot seal the wrong value. */
export async function shareUseOnly(input: { session: VaultSession; entries: VaultEntry[]; sourceEntries?: VaultEntry[]; request: UseOnlyShareRequest }): Promise<{
  session: VaultSession; records: UseOnlyLedgerRecord[]
}> {
  const ledger = await readOwnedUseOnlyLedger(input.session)
  const keys = await listRecipientFillKeys(input.session, input.request.recipientUserId)
  const { record, capsules } = await prepareUseOnlyPublication({
    ownerUserId: input.session.identity.userId, entries: input.sourceEntries ?? input.entries, keys, request: input.request,
  })
  let records = [...ledger, record]
  let session = await saveLedger(input.entries, input.session, records)
  await publishUseOnlyShare(session, { share: record.share, catalog: record.catalog, capsules,
    catalog_envelopes: await sealUseOnlyCatalogForDevices(record.catalog, keys) })
  records = replace(records, { ...record, publishState: 'published' })
  session = await saveLedger(input.entries, session, records)
  return { session, records }
}

/** Publishes a share that was saved but not acknowledged by the server, with the recipient's current devices. */
export async function retryUseOnlyShare(input: { session: VaultSession; entries: VaultEntry[]; sourceEntries?: VaultEntry[]; record: UseOnlyLedgerRecord }): Promise<{
  session: VaultSession; records: UseOnlyLedgerRecord[]
}> {
  const ledger = await readOwnedUseOnlyLedger(input.session)
  const current = ledger.find((record) => record.id === input.record.id)
  if (!current || current.share.revoked_at !== null) throw new Error(t('この共有は再送できません。'))
  const keys = await listRecipientFillKeys(input.session, current.share.recipient_user_id)
  if (keys.length === 0) throw new UseOnlyNoFillKeyError()
  const source = input.sourceEntries ?? input.entries
  const capsules = await sealCapsules(current, source, keys)
  await publishUseOnlyShare(input.session, { share: current.share, catalog: current.catalog, capsules,
    catalog_envelopes: await sealUseOnlyCatalogForDevices(current.catalog, keys) })
  const drafts = current.bindings.map((binding) => {
    const row = current.catalog.find((item) => item.entry_ref === binding.entry_ref)
    return { entry_id: binding.entry_id, display_title: row?.display_title ?? '', category_path: row?.category_path ?? '', allowed_origins: row?.allowed_origins ?? [] }
  })
  const published = await markCurrentUseOnlyProjection({ record: { ...current, publishState: 'published' }, drafts, entries: source, keys })
  const records = replace(ledger, published)
  return { session: await saveLedger(input.entries, input.session, records), records }
}

/**
 * A share already on the server, sealed again for the recipient's devices as they are now (a device or the
 * browser extension added since). Uses the capsule endpoint, which raises the revision; nothing changes when
 * the recipient's devices and the entries are as they were.
 */
export async function resealUseOnlyShare(input: { session: VaultSession; entries: VaultEntry[]; sourceEntries?: VaultEntry[]; record: UseOnlyLedgerRecord }): Promise<{
  session: VaultSession; records: UseOnlyLedgerRecord[]; changed: boolean
}> {
  const ledger = await readOwnedUseOnlyLedger(input.session)
  const current = ledger.find((record) => record.id === input.record.id)
  if (!current || current.share.revoked_at !== null || current.publishState === 'pending') throw new Error(t('この共有は送り直せません。'))
  const result = await followAndPersistLiveUseOnlyShares({ session: input.session, entries: input.entries,
    sourceEntries: input.sourceEntries, recordIds: [current.id], ledger })
  if (result.skippedNoFillKey > 0) throw new UseOnlyNoFillKeyError()
  return { session: result.session, records: result.records, changed: result.records.find((record) => record.id === current.id) !== current }
}

export async function migrateUseOnlyCatalogsOnUnlock(session: VaultSession, isCurrent: () => boolean): Promise<void> {
  if (session.identity.role !== 'owner' || !session.useOnlyTrustKey) return
  const ledger = await readOwnedUseOnlyLedger(session)
  for (const record of ledger) {
    if (!isCurrent()) return
    if (record.publishState === 'pending' || record.share.revoked_at !== null) continue
    try {
      if (!await hasMatchingLegacyUseOnlyCatalog(session, record) || !isCurrent()) continue
      const keys = await listRecipientFillKeys(session, record.share.recipient_user_id)
      if (!keys.length || !isCurrent()) continue
      const envelopes = await sealUseOnlyCatalogForDevices(record.catalog, keys)
      if (isCurrent()) await migrateUseOnlyCatalog(session, record.share, envelopes)
    } catch {
      // A changed share or a device still awaiting approval can be retried at the next unlock.
    }
  }
}

/** Stops the share on the server, then marks it revoked in the ledger. A share the server never received is only marked. */
export async function revokeOwnedUseOnlyShare(input: { session: VaultSession; entries: VaultEntry[]; record: UseOnlyLedgerRecord; now?: string }): Promise<{
  session: VaultSession; records: UseOnlyLedgerRecord[]
}> {
  const ledger = await readOwnedUseOnlyLedger(input.session)
  const current = ledger.find((record) => record.id === input.record.id)
  if (!current) throw new Error(t('この共有は見つかりません。'))
  if (current.publishState !== 'pending') await revokePublishedUseOnlyShare(input.session, current.id)
  const share = revokeUseOnlyShare(current.share, input.now ?? new Date().toISOString())
  const records = replace(ledger, { ...current, share, revokedAt: share.revoked_at, catalog: catalogAfterRevoke(current.catalog, share) })
  return { session: await saveLedger(input.entries, input.session, records), records }
}
