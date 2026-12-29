// Follow live folder/space use_only shares when Owner adds HTTPS descendants.
// Reuses UseOnlyCatalogEntryV1 + PUT /use-only-shares/{id}/capsules. No extra wire.
import { collectUseOnlyDrafts } from '../components/UseOnlyShareDialog'
import { fromB64url, sealUseOnlyCapsuleWeb, sealUseOnlyCatalogWeb } from '../core/useOnlyCapsule'
import {
  parseUseOnlyCatalogEntryV1,
  parseUseOnlyShareV2,
  projectUseOnlyShare,
  toUseOnlyLedgerSettings,
  type OwnerEntryRefBinding,
  type UseOnlyCatalogEntryV1,
  type UseOnlyLedgerRecord,
} from '../core/useOnlySharing'
import { toBase64Url } from '../core/encoding'
import { entryField, type VaultEntry } from '../features/vault/types'
import { saveLocalVault, type VaultSession } from '../storage/vaultPersistence'
import { t } from '../i18n'
import { SyncHttpError } from './syncClient'
import { appendUseOnlyCatalog, listRecipientFillKeys, readPublishedUseOnlyState, type RecipientFillKey } from './useOnlySync'

export function sealUseOnlyCatalogForDevices(catalog: readonly UseOnlyCatalogEntryV1[], keys: readonly RecipientFillKey[]) {
  return Promise.all(catalog.filter((row) => row.usable).flatMap((row) => keys.map((key) => sealUseOnlyCatalogWeb({
    share_id: row.share_id,
    entry_ref: row.entry_ref,
    recipient_device_id: key.device_id,
    device_fill_key_id: key.device_fill_key_id,
    key_generation: key.key_generation,
    catalog_revision: row.revision,
    recipientPublicKey: fromB64url(key.public_key_base64url),
    metadata: row,
  }))))
}

export async function sealUseOnlyCatalogCapsules(input: {
  shareId: string
  catalogs: readonly UseOnlyCatalogEntryV1[]
  bindings: readonly OwnerEntryRefBinding[]
  entries: readonly VaultEntry[]
  keys: readonly RecipientFillKey[]
  capsuleRevision: number
}): Promise<Record<string, unknown>[]> {
  const capsules: Record<string, unknown>[] = []
  for (const catalog of input.catalogs) {
    const binding = input.bindings.find((item) => item.entry_ref === catalog.entry_ref)
    const entry = binding ? input.entries.find((item) => item.id === binding.entry_id) : undefined
    if (!entry) throw new Error(t('共有する項目が金庫に見つかりません。'))
    const plaintext = entry.kind === 'card'
      ? {
          fields: entry.fields.filter((field) => ['card-holder', 'card-number', 'card-expiry', 'card-cvc'].includes(field.purpose) && field.value !== '')
            .map((field) => ({ purpose: field.purpose as 'card-holder' | 'card-number' | 'card-expiry' | 'card-cvc', label: field.label, value: field.value })),
          macro_id: null,
        }
      : (() => {
          const totp = entryField(entry, 'otp-secret')
          return {
            fields: [
              { purpose: 'username' as const, value: entryField(entry, 'username') || entryField(entry, 'email') },
              { purpose: 'password' as const, value: entryField(entry, 'password') },
              ...(totp ? [{ purpose: 'totp' as const, value: totp }] : []),
            ].filter((field) => field.value !== ''),
            macro_id: entry.autoTypeRules?.[0]?.id ?? null,
          }
        })()
    for (const key of input.keys) {
      capsules.push(await sealUseOnlyCapsuleWeb({
        share_id: input.shareId,
        entry_ref: catalog.entry_ref,
        recipient_device_id: key.device_id,
        device_fill_key_id: key.device_fill_key_id,
        capsule_revision: input.capsuleRevision,
        allowed_origins: catalog.allowed_origins,
        recipientPublicKey: fromB64url(key.public_key_base64url),
        plaintext,
      }))
    }
  }
  return capsules
}

async function projectionFingerprint(
  record: UseOnlyLedgerRecord,
  drafts: readonly { entry_id: string; display_title: string; category_path: string; allowed_origins: string[] }[],
  entries: readonly VaultEntry[],
  keys: readonly RecipientFillKey[],
): Promise<string> {
  const source = drafts.map((draft) => {
    const entry = entries.find((item) => item.id === draft.entry_id)
    return [draft.entry_id, draft.display_title, draft.category_path, [...draft.allowed_origins].sort(), entry?.updatedAt ?? '',
      entry?.fields.map((field) => [field.purpose, field.label, field.value]) ?? [], entry?.autoTypeRules?.[0]?.id ?? null]
  }).sort((left, right) => String(left[0]).localeCompare(String(right[0])))
  const devices = keys.map((key) => [key.device_id, key.device_fill_key_id, key.key_generation, key.public_key_base64url])
    .sort((left, right) => String(left[0]).localeCompare(String(right[0])))
  const bytes = new TextEncoder().encode(JSON.stringify([1, record.share.share_id, source, devices]))
  return toBase64Url(new Uint8Array(await crypto.subtle.digest('SHA-256', bytes)))
}

function refreshCatalog(
  record: UseOnlyLedgerRecord,
  drafts: readonly { entry_id: string; display_title: string; category_path: string; allowed_origins: string[] }[],
  revision: number,
): UseOnlyCatalogEntryV1[] {
  const byEntry = new Map(drafts.map((draft) => [draft.entry_id, draft]))
  return record.catalog.map((catalog) => {
    const binding = record.bindings.find((item) => item.entry_ref === catalog.entry_ref)
    const draft = binding ? byEntry.get(binding.entry_id) : undefined
    const parsed = parseUseOnlyCatalogEntryV1({
      ...catalog,
      ...(draft ? {
        display_title: draft.display_title,
        category_path: draft.category_path,
        allowed_origins: draft.allowed_origins,
        usable: true,
      } : { usable: false }),
      revision,
    })
    if (!parsed) throw new Error(t('自動入力専用の共有の形式が正しくありません。'))
    return parsed
  })
}

/**
 * An append can reach the server and still be missing here, when saving the vault afterwards failed. The
 * server then refuses every later append: it wants its own next revision and every reference it already has.
 * References only the server knows go to the entries being added now, and any left over stay unusable.
 */
export function rebaseOnPublishedUseOnlyState(
  record: UseOnlyLedgerRecord,
  added: readonly UseOnlyCatalogEntryV1[],
  published: { revision: number; entryRefs: readonly string[] },
): UseOnlyLedgerRecord {
  const known = new Set(record.catalog.map((row) => row.entry_ref))
  const lost = published.entryRefs.filter((ref) => !known.has(ref))
  const adopted = new Map(added.flatMap((row, index) => lost[index] ? [[row.entry_ref, lost[index]] as const] : []))
  const template = record.catalog[0]
  const spare = template ? lost.slice(added.length) : []
  return {
    ...record,
    share: { ...record.share, revision: published.revision + 1 },
    catalog: [
      ...record.catalog.map((row) => ({ ...row, entry_ref: adopted.get(row.entry_ref) ?? row.entry_ref })),
      ...spare.map((entry_ref) => ({ ...template!, entry_ref, display_title: t('削除された項目'), category_path: '', usable: false })),
    ],
    bindings: [
      ...record.bindings.map((row) => ({ ...row, entry_ref: adopted.get(row.entry_ref) ?? row.entry_ref })),
      // The ledger pairs every row with an entry; this id belongs to none, so the row stays unusable.
      ...spare.map((entry_ref) => ({ entry_id: crypto.randomUUID(), entry_ref })),
    ],
  }
}

export async function markCurrentUseOnlyProjection(input: {
  record: UseOnlyLedgerRecord
  drafts: readonly { entry_id: string; display_title: string; category_path: string; allowed_origins: string[] }[]
  entries: readonly VaultEntry[]
  keys: readonly RecipientFillKey[]
}): Promise<UseOnlyLedgerRecord> {
  return {
    ...input.record,
    projectionHash: await projectionFingerprint(input.record, input.drafts, input.entries, input.keys),
    projectedFillKeyIds: input.keys.map((key) => key.device_fill_key_id).sort(),
  }
}

export async function followAndPersistLiveUseOnlyShares(input: {
  session: VaultSession
  entries: VaultEntry[]
  /** The entries to seal from (the open vault). Saving always uses `entries`. */
  sourceEntries?: readonly VaultEntry[]
  /** Only these shares; the rest of the ledger is kept as it is. */
  recordIds?: readonly string[]
  ledger: readonly UseOnlyLedgerRecord[]
  now?: string
}): Promise<{
  session: VaultSession
  records: UseOnlyLedgerRecord[]
  added: number
  skippedNoFillKey: number
}> {
  const now = input.now ?? new Date().toISOString()
  let session = input.session
  const records = [...input.ledger]
  let added = 0
  let skippedNoFillKey = 0
  for (let i = 0; i < records.length; i += 1) {
    const record = records[i]
    if (!record) continue
    if (record.publishState === 'pending') continue
    if (input.recordIds && !input.recordIds.includes(record.id)) continue
    const source = input.sourceEntries ?? input.entries
    const cardOrigins = Object.fromEntries(record.bindings.flatMap((binding) => {
      const catalog = record.catalog.find((item) => item.entry_ref === binding.entry_ref)
      return catalog?.allowed_origins[0] ? [[binding.entry_id, catalog.allowed_origins[0]]] : []
    }))
    const drafts = collectUseOnlyDrafts(source, record.share.scope_kind, record.share.scope_root_id, cardOrigins)
    if (record.share.revoked_at !== null) continue
    const projected = projectUseOnlyShare(record, drafts, now)
    const keys = await listRecipientFillKeys(session, record.share.recipient_user_id)
    if (keys.length === 0) {
      skippedNoFillKey += 1
      continue
    }
    const fingerprint = await projectionFingerprint(projected.record, drafts, source, keys)
    if (projected.added.length === 0 && fingerprint === record.projectionHash) continue
    const revision = projected.added.length > 0 ? projected.record.share.revision : projected.record.share.revision + 1
    const publish = async (base: UseOnlyLedgerRecord, revision: number): Promise<UseOnlyLedgerRecord> => {
      const share = parseUseOnlyShareV2({ ...base.share, revision })
      if (!share) throw new Error(t('自動入力専用の共有の形式が正しくありません。'))
      const catalog = refreshCatalog(base, drafts, revision)
      const refreshedRecord: UseOnlyLedgerRecord = {
        ...base,
        share,
        catalog,
        lastUsedAt: now,
        projectionHash: fingerprint,
        projectedFillKeyIds: keys.map((key) => key.device_fill_key_id).sort(),
      }
      const capsules = await sealUseOnlyCatalogCapsules({
        shareId: record.share.share_id,
        catalogs: catalog.filter((entry) => entry.usable),
        bindings: refreshedRecord.bindings,
        entries: source,
        keys,
        capsuleRevision: revision,
      })
      await appendUseOnlyCatalog(session, record.share.share_id, {
        catalog,
        capsules,
        catalog_envelopes: await sealUseOnlyCatalogForDevices(catalog, keys),
      })
      return refreshedRecord
    }
    try {
      records[i] = await publish(projected.record, revision)
    } catch (error) {
      if (!(error instanceof SyncHttpError) || (error.status !== 400 && error.status !== 409)) throw error
      const published = await readPublishedUseOnlyState(session, record.share.share_id).catch(() => null)
      if (!published || published.revision < revision) throw error
      records[i] = await publish(rebaseOnPublishedUseOnlyState(projected.record, projected.added, published), published.revision + 1)
    }
    added += projected.added.length
    session = await saveLocalVault(input.entries, session, undefined, toUseOnlyLedgerSettings(records))
  }
  return { session, records, added, skippedNoFillKey }
}
