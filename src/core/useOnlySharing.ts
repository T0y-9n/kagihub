// ---- use_only for shared credentials ----
//
// A new share does not give the recipient the item DEK, only a catalog without secrets and,
// at a later stage, a capsule held per device.
// This file only holds the V2 share and catalog contracts, with no UI, server or extension code.
import {
  dropRecipient,
  hasRecipientItemDek,
  type WrappedItemKey,
} from './itemKeys'

const RFC3339_UTC = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z$/u
const UUID_V4 =
  /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/iu

const SHARE_KEYS = [
  'schema_version',
  'share_id',
  'owner_user_id',
  'recipient_user_id',
  'scope_kind',
  'scope_root_id',
  'access_mode',
  'created_at',
  'revoked_at',
  'revision',
] as const

const CATALOG_KEYS = [
  'schema_version',
  'share_id',
  'entry_ref',
  'display_title',
  'category_path',
  'allowed_origins',
  'access_mode',
  'usable',
  'revision',
] as const

const SECRET_CATALOG_KEYS = new Set([
  'username',
  'password',
  'email',
  'account-id',
  'account_id',
  'totp',
  'otp-secret',
  'otp_secret',
  'fields',
  'value',
  'entry_id',
  'entryId',
  'secret',
  'totp_seed',
  'field_count',
  'secret_length',
])

export type UseOnlyScopeKind = 'entry' | 'folder' | 'space'

/**
 * Wire format of a new share. Field names follow the spec; do not add aliases (later stages rely on
 * them).
 */
export interface UseOnlyShareV2 {
  schema_version: 2
  share_id: string
  owner_user_id: string
  recipient_user_id: string
  scope_kind: UseOnlyScopeKind
  scope_root_id: string
  access_mode: 'use_only'
  created_at: string
  revoked_at: string | null
  revision: number
}

/** Catalog synced to the recipient. Has no secret fields. */
export interface UseOnlyCatalogEntryV1 {
  schema_version: 1
  share_id: string
  entry_ref: string
  display_title: string
  category_path: string
  allowed_origins: string[]
  access_mode: 'use_only'
  usable: boolean
  revision: number
}

/** Owner-only mapping from the source entry to the opaque entry_ref. Never put in the catalog. */
export interface OwnerEntryRefBinding {
  entry_id: string
  entry_ref: string
}

export interface UseOnlyCatalogDraft {
  entry_id: string
  display_title: string
  category_path: string
  allowed_origins: string[]
}

export interface CreateUseOnlyShareInput {
  share_id?: string
  owner_user_id: string
  recipient_user_id: string
  scope_kind: UseOnlyScopeKind
  scope_root_id: string
  created_at: string
  entries: readonly UseOnlyCatalogDraft[]
  keys: WrappedItemKey[]
}

export interface CreateUseOnlyShareResult {
  share: UseOnlyShareV2
  catalog: UseOnlyCatalogEntryV1[]
  owner_bindings: OwnerEntryRefBinding[]
  keys: WrappedItemKey[]
}

export function isUuidV4(value: unknown): value is string {
  return typeof value === 'string' && UUID_V4.test(value)
}

function isRfc3339Utc(value: unknown): value is string {
  return typeof value === 'string' && RFC3339_UTC.test(value) && Number.isFinite(Date.parse(value))
}

function exactRecord(
  value: unknown,
  keys: readonly string[],
): Record<string, unknown> | null {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) return null
  const rec = value as Record<string, unknown>
  const got = Object.keys(rec)
  if (got.length !== keys.length) return null
  for (const key of keys) {
    if (!Object.prototype.hasOwnProperty.call(rec, key)) return null
  }
  return rec
}

function isHttpsOrigin(value: string): boolean {
  try {
    const url = new URL(value)
    return url.protocol === 'https:' && url.origin === value
  } catch {
    return false
  }
}

function mintEntryRef(entryId: string): string {
  for (let i = 0; i < 8; i += 1) {
    const ref = crypto.randomUUID()
    if (ref !== entryId) return ref
  }
  throw new Error('failed to mint opaque entry_ref')
}

function parseScopeKind(value: unknown): UseOnlyScopeKind | null {
  return value === 'entry' || value === 'folder' || value === 'space' ? value : null
}

function parseRevision(value: unknown): number | null {
  return typeof value === 'number' && Number.isInteger(value) && value >= 1 ? value : null
}

export function parseUseOnlyShareV2(value: unknown): UseOnlyShareV2 | null {
  const rec = exactRecord(value, SHARE_KEYS)
  if (rec === null) return null
  if (rec['schema_version'] !== 2) return null
  if (rec['access_mode'] !== 'use_only') return null
  const share_id = rec['share_id']
  const owner_user_id = rec['owner_user_id']
  const recipient_user_id = rec['recipient_user_id']
  const scope_root_id = rec['scope_root_id']
  const created_at = rec['created_at']
  const scope_kind = parseScopeKind(rec['scope_kind'])
  const revision = parseRevision(rec['revision'])
  const revoked_at = rec['revoked_at']
  if (
    !isUuidV4(share_id) ||
    !isUuidV4(owner_user_id) ||
    !isUuidV4(recipient_user_id) ||
    typeof scope_root_id !== 'string' ||
    scope_root_id === '' ||
    scope_kind === null ||
    !isRfc3339Utc(created_at) ||
    revision === null
  ) {
    return null
  }
  if (revoked_at !== null && !isRfc3339Utc(revoked_at)) return null
  return {
    schema_version: 2,
    share_id,
    owner_user_id,
    recipient_user_id,
    scope_kind,
    scope_root_id,
    access_mode: 'use_only',
    created_at,
    revoked_at,
    revision,
  }
}

export function parseUseOnlyCatalogEntryV1(value: unknown): UseOnlyCatalogEntryV1 | null {
  if (typeof value === 'object' && value !== null && !Array.isArray(value)) {
    for (const key of Object.keys(value as Record<string, unknown>)) {
      if (SECRET_CATALOG_KEYS.has(key)) return null
    }
  }
  const rec = exactRecord(value, CATALOG_KEYS)
  if (rec === null) return null
  if (rec['schema_version'] !== 1) return null
  if (rec['access_mode'] !== 'use_only') return null
  const share_id = rec['share_id']
  const entry_ref = rec['entry_ref']
  const display_title = rec['display_title']
  const category_path = rec['category_path']
  const revision = parseRevision(rec['revision'])
  const usable = rec['usable']
  const origins = rec['allowed_origins']
  if (
    !isUuidV4(share_id) ||
    !isUuidV4(entry_ref) ||
    typeof display_title !== 'string' ||
    display_title === '' ||
    typeof category_path !== 'string' ||
    revision === null ||
    typeof usable !== 'boolean' ||
    !Array.isArray(origins) ||
    origins.length === 0 ||
    origins.some((origin) => typeof origin !== 'string' || !isHttpsOrigin(origin))
  ) {
    return null
  }
  return {
    schema_version: 1,
    share_id,
    entry_ref,
    display_title,
    category_path,
    allowed_origins: origins,
    access_mode: 'use_only',
    usable,
    revision,
  }
}

/**
 * Create a new use_only share. No WrappedItemKey is made for the recipient, and that
 * recipient's wraps for the covered items are removed from the given keys.
 */
export function createUseOnlyShare(input: CreateUseOnlyShareInput): CreateUseOnlyShareResult {
  if (!isUuidV4(input.owner_user_id) || !isUuidV4(input.recipient_user_id)) {
    throw new Error('owner_user_id and recipient_user_id must be UUID v4')
  }
  if (input.owner_user_id === input.recipient_user_id) {
    throw new Error('recipient cannot be the owner')
  }
  if (input.scope_root_id === '') throw new Error('scope_root_id is required')
  if (!isRfc3339Utc(input.created_at)) throw new Error('created_at must be UTC RFC3339')
  if (input.entries.length === 0) throw new Error('at least one catalog entry is required')
  if (input.scope_kind === 'entry' && input.entries.length !== 1) {
    throw new Error('entry scope requires exactly one catalog draft')
  }
  if (input.scope_kind === 'entry' && input.entries[0]?.entry_id !== input.scope_root_id) {
    throw new Error('entry scope_root_id must equal the sole entry_id')
  }

  const share_id = input.share_id ?? crypto.randomUUID()
  if (!isUuidV4(share_id)) throw new Error('share_id must be UUID v4')

  const owner_bindings: OwnerEntryRefBinding[] = []
  const catalog: UseOnlyCatalogEntryV1[] = []
  const seenEntryIds = new Set<string>()

  for (const draft of input.entries) {
    if (draft.entry_id === '' || seenEntryIds.has(draft.entry_id)) {
      throw new Error('catalog draft entry_id is missing or duplicated')
    }
    seenEntryIds.add(draft.entry_id)
    if (draft.display_title === '') throw new Error('display_title is required')
    if (draft.allowed_origins.length === 0 || draft.allowed_origins.some((o) => !isHttpsOrigin(o))) {
      throw new Error('allowed_origins must be nonempty HTTPS origins')
    }
    const entry_ref = mintEntryRef(draft.entry_id)
    owner_bindings.push({ entry_id: draft.entry_id, entry_ref })
    const parsed = parseUseOnlyCatalogEntryV1({
      schema_version: 1,
      share_id,
      entry_ref,
      display_title: draft.display_title,
      category_path: draft.category_path,
      allowed_origins: draft.allowed_origins,
      access_mode: 'use_only',
      usable: true,
      revision: 1,
    })
    if (parsed === null) throw new Error('catalog entry rejected')
    catalog.push(parsed)
  }

  let keys = input.keys
  for (const draft of input.entries) {
    keys = dropRecipient(keys, draft.entry_id, input.recipient_user_id)
  }
  for (const draft of input.entries) {
    if (hasRecipientItemDek(keys, draft.entry_id, input.recipient_user_id)) {
      throw new Error('use_only share must not carry a recipient item DEK')
    }
  }

  const share = parseUseOnlyShareV2({
    schema_version: 2,
    share_id,
    owner_user_id: input.owner_user_id,
    recipient_user_id: input.recipient_user_id,
    scope_kind: input.scope_kind,
    scope_root_id: input.scope_root_id,
    access_mode: 'use_only',
    created_at: input.created_at,
    revoked_at: null,
    revision: 1,
  })
  if (share === null) throw new Error('use_only share rejected')

  return { share, catalog, owner_bindings, keys }
}

export function revokeUseOnlyShare(share: UseOnlyShareV2, now: string): UseOnlyShareV2 {
  if (!isRfc3339Utc(now)) throw new Error('revoked_at must be UTC RFC3339')
  if (share.revoked_at !== null) return share
  const next = parseUseOnlyShareV2({
    ...share,
    revoked_at: now,
    revision: share.revision + 1,
  })
  if (next === null) throw new Error('revoked use_only share rejected')
  return next
}

export function catalogAfterRevoke(
  catalog: readonly UseOnlyCatalogEntryV1[],
  share: UseOnlyShareV2,
): UseOnlyCatalogEntryV1[] {
  return catalog.map((entry) => {
    if (entry.share_id !== share.share_id) return entry
    const next = parseUseOnlyCatalogEntryV1({
      ...entry,
      usable: false,
      revision: share.revision,
    })
    if (next === null) throw new Error('revoked catalog entry rejected')
    return next
  })
}

/** Owner personal vault document ledger. Bindings stay out of Recipient documents. */
export interface UseOnlyLedgerRecord {
  id: string
  revokedAt: string | null
  lastUsedAt: string
  share: UseOnlyShareV2
  catalog: UseOnlyCatalogEntryV1[]
  bindings: OwnerEntryRefBinding[]
  projectionHash?: string
  projectedFillKeyIds?: string[]
  publishState?: 'pending' | 'published'
}

export function toUseOnlyLedgerSettings(records: readonly UseOnlyLedgerRecord[]): { useOnlyShares: UseOnlyLedgerRecord[] } {
  return { useOnlyShares: [...records] }
}

export function parseUseOnlyLedger(settings: { useOnlyShares?: unknown } | undefined): UseOnlyLedgerRecord[] {
  const raw = Array.isArray(settings?.useOnlyShares) ? settings.useOnlyShares : []
  const records: UseOnlyLedgerRecord[] = []
  for (const item of raw) {
    if (!item || typeof item !== 'object' || Array.isArray(item)) continue
    const rec = item as Record<string, unknown>
    const share = parseUseOnlyShareV2(rec.share)
    if (!share || typeof rec.id !== 'string' || rec.id !== share.share_id) continue
    if (!Array.isArray(rec.catalog) || !Array.isArray(rec.bindings)) continue
    const catalog: UseOnlyCatalogEntryV1[] = []
    for (const row of rec.catalog) {
      const parsed = parseUseOnlyCatalogEntryV1(row)
      if (parsed === null || parsed.share_id !== share.share_id) {
        catalog.length = 0
        break
      }
      catalog.push(parsed)
    }
    if (catalog.length !== rec.catalog.length) continue
    const bindings: OwnerEntryRefBinding[] = []
    for (const row of rec.bindings) {
      if (!row || typeof row !== 'object' || Array.isArray(row)) continue
      const bind = row as Record<string, unknown>
      if (typeof bind.entry_id !== 'string' || typeof bind.entry_ref !== 'string') continue
      if (!isUuidV4(bind.entry_ref) || bind.entry_ref === bind.entry_id) continue
      bindings.push({ entry_id: bind.entry_id, entry_ref: bind.entry_ref })
    }
    if (bindings.length !== catalog.length) continue
    records.push({
      id: share.share_id,
      revokedAt: share.revoked_at,
      lastUsedAt: typeof rec.lastUsedAt === 'string' ? rec.lastUsedAt : share.created_at,
      share,
      catalog,
      bindings,
      ...(typeof rec.projectionHash === 'string' ? { projectionHash: rec.projectionHash } : {}),
      ...(Array.isArray(rec.projectedFillKeyIds) && rec.projectedFillKeyIds.every((item) => typeof item === 'string')
        ? { projectedFillKeyIds: [...rec.projectedFillKeyIds] as string[] } : {}),
      ...(rec.publishState === 'pending' || rec.publishState === 'published' ? { publishState: rec.publishState } : {}),
    })
  }
  return records
}

export function ledgerFromCreated(
  created: CreateUseOnlyShareResult,
  now: string,
): UseOnlyLedgerRecord {
  return {
    id: created.share.share_id,
    revokedAt: created.share.revoked_at,
    lastUsedAt: now,
    share: created.share,
    catalog: created.catalog,
    bindings: created.owner_bindings,
  }
}

/** Later-added descendants under a live folder/space share. Entry shares do not grow. */
export function projectUseOnlyShare(
  record: UseOnlyLedgerRecord,
  drafts: readonly UseOnlyCatalogDraft[],
  now: string,
): { record: UseOnlyLedgerRecord; added: UseOnlyCatalogEntryV1[] } {
  if (record.share.revoked_at !== null || record.share.scope_kind === 'entry') {
    return { record, added: [] }
  }
  const bound = new Set(record.bindings.map((item) => item.entry_id))
  const fresh = drafts.filter((draft) => !bound.has(draft.entry_id))
  if (fresh.length === 0) return { record, added: [] }
  const revision = record.share.revision + 1
  const added: UseOnlyCatalogEntryV1[] = []
  const bindings = [...record.bindings]
  const catalog = record.catalog.map((entry) => {
    const next = parseUseOnlyCatalogEntryV1({ ...entry, revision })
    if (next === null) throw new Error('projected catalog rejected')
    return next
  })
  for (const draft of fresh) {
    const entry_ref = mintEntryRef(draft.entry_id)
    const parsed = parseUseOnlyCatalogEntryV1({
      schema_version: 1,
      share_id: record.share.share_id,
      entry_ref,
      display_title: draft.display_title,
      category_path: draft.category_path,
      allowed_origins: draft.allowed_origins,
      access_mode: 'use_only',
      usable: true,
      revision,
    })
    if (parsed === null) throw new Error('projected catalog rejected')
    bindings.push({ entry_id: draft.entry_id, entry_ref })
    catalog.push(parsed)
    added.push(parsed)
  }
  const share = parseUseOnlyShareV2({ ...record.share, revision })
  if (share === null) throw new Error('projected share rejected')
  return {
    record: {
      id: share.share_id,
      revokedAt: share.revoked_at,
      lastUsedAt: now,
      share,
      catalog,
      bindings,
    },
    added,
  }
}
