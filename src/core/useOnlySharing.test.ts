import { describe, expect, it } from 'vitest'
import {
  generateItemDek,
  hasRecipientItemDek,
  wrapItemKey,
  wrapItemKeyForAccessMode,
  OWNER_RECIPIENT,
  type WrappedItemKey,
} from './itemKeys'
import { randomBytes } from './encoding'
import {
  catalogAfterRevoke,
  createUseOnlyShare,
  ledgerFromCreated,
  parseUseOnlyCatalogEntryV1,
  parseUseOnlyShareV2,
  projectUseOnlyShare,
  revokeUseOnlyShare,
} from './useOnlySharing'

const OWNER = '11111111-1111-4111-8111-111111111111'
const RECIPIENT = '22222222-2222-4222-8222-222222222222'
const SHARE = '33333333-3333-4333-8333-333333333333'
const ENTRY = '44444444-4444-4444-8444-444444444444'
const NOW = '2026-09-12T11:00:00.000Z'
const LATER = '2026-09-12T12:00:00.000Z'
const ORIGIN = 'https://bank.example'

function draft(over: Partial<{ entry_id: string; display_title: string; category_path: string; allowed_origins: string[] }> = {}) {
  return {
    entry_id: ENTRY,
    display_title: '大垣共立銀行',
    category_path: 'logins/banks',
    allowed_origins: [ORIGIN],
    ...over,
  }
}

const baseShare = {
  schema_version: 2 as const,
  share_id: SHARE,
  owner_user_id: OWNER,
  recipient_user_id: RECIPIENT,
  scope_kind: 'entry' as const,
  scope_root_id: ENTRY,
  access_mode: 'use_only' as const,
  created_at: NOW,
  revoked_at: null,
  revision: 1,
}

describe('UseOnlyShareV2', () => {
  it('accepts the exact §25.10.14 shape', () => {
    expect(parseUseOnlyShareV2(baseShare)).toEqual(baseShare)
  })

  it('rejects unknown fields', () => {
    expect(parseUseOnlyShareV2({ ...baseShare, extra: 1 })).toBeNull()
  })

  it('rejects missing fields and non-use_only access_mode', () => {
    const { revision: _r, ...missing } = baseShare
    expect(parseUseOnlyShareV2(missing)).toBeNull()
    expect(parseUseOnlyShareV2({ ...baseShare, access_mode: 'legacy_readable' })).toBeNull()
    expect(parseUseOnlyShareV2({ ...baseShare, schema_version: 1 })).toBeNull()
  })

  it('accepts UTC RFC 3339 timestamps without requiring milliseconds', () => {
    expect(parseUseOnlyShareV2({
      ...baseShare,
      created_at: '2026-09-12T11:00:00Z',
    })?.created_at).toBe('2026-09-12T11:00:00Z')
  })
})

describe('UseOnlyCatalogEntryV1', () => {
  const catalog = {
    schema_version: 1 as const,
    share_id: SHARE,
    entry_ref: '55555555-5555-4555-8555-555555555555',
    display_title: '大垣共立銀行',
    category_path: 'logins/banks',
    allowed_origins: [ORIGIN],
    access_mode: 'use_only' as const,
    usable: true,
    revision: 1,
  }

  it('accepts the exact secret-free keys', () => {
    expect(parseUseOnlyCatalogEntryV1(catalog)).toEqual(catalog)
  })

  it('rejects secret keys, owner entry_id, and unknown fields', () => {
    expect(parseUseOnlyCatalogEntryV1({ ...catalog, password: 'secret' })).toBeNull()
    expect(parseUseOnlyCatalogEntryV1({ ...catalog, entry_id: ENTRY })).toBeNull()
    expect(parseUseOnlyCatalogEntryV1({ ...catalog, fields: [] })).toBeNull()
    expect(parseUseOnlyCatalogEntryV1({ ...catalog, extra: true })).toBeNull()
  })

  it('rejects non-HTTPS origins and empty origin lists', () => {
    expect(parseUseOnlyCatalogEntryV1({ ...catalog, allowed_origins: ['http://bank.example'] })).toBeNull()
    expect(parseUseOnlyCatalogEntryV1({ ...catalog, allowed_origins: [`${ORIGIN}/login`] })).toBeNull()
    expect(parseUseOnlyCatalogEntryV1({ ...catalog, allowed_origins: [] })).toBeNull()
  })
})

describe('createUseOnlyShare', () => {
  it('stamps use_only, mints opaque entry_ref, and does not wrap a recipient item DEK', async () => {
    const dek = generateItemDek()
    const prior: WrappedItemKey[] = [
      await wrapItemKey(dek, randomBytes(32), ENTRY, OWNER_RECIPIENT, 'vault-1'),
      await wrapItemKey(dek, randomBytes(32), ENTRY, RECIPIENT, 'vault-1'),
    ]
    const out = createUseOnlyShare({
      share_id: SHARE,
      owner_user_id: OWNER,
      recipient_user_id: RECIPIENT,
      scope_kind: 'entry',
      scope_root_id: ENTRY,
      created_at: NOW,
      entries: [draft()],
      keys: prior,
    })
    expect(out.share.access_mode).toBe('use_only')
    expect(out.share.schema_version).toBe(2)
    expect(out.catalog).toHaveLength(1)
    expect(out.catalog[0]?.entry_ref).not.toBe(ENTRY)
    expect(out.catalog[0]?.entry_ref).toBe(out.owner_bindings[0]?.entry_ref)
    expect(out.owner_bindings[0]?.entry_id).toBe(ENTRY)
    expect(Object.keys(out.catalog[0] ?? {}).sort()).toEqual([
      'access_mode',
      'allowed_origins',
      'category_path',
      'display_title',
      'entry_ref',
      'revision',
      'schema_version',
      'share_id',
      'usable',
    ])
    expect(hasRecipientItemDek(out.keys, ENTRY, RECIPIENT)).toBe(false)
    expect(hasRecipientItemDek(out.keys, ENTRY, OWNER_RECIPIENT)).toBe(false)
    expect(out.keys.some((k) => k.entryId === ENTRY && k.recipientId === OWNER_RECIPIENT)).toBe(true)
    expect(await wrapItemKeyForAccessMode(
      dek, randomBytes(32), ENTRY, RECIPIENT, 'vault-1', 'use_only',
    )).toBeNull()
  })

  it('does not copy credential fields into the catalog', () => {
    const out = createUseOnlyShare({
      owner_user_id: OWNER,
      recipient_user_id: RECIPIENT,
      scope_kind: 'entry',
      scope_root_id: ENTRY,
      created_at: NOW,
      entries: [draft()],
      keys: [],
    })
    const json = JSON.stringify(out.catalog)
    expect(json).not.toContain('password')
    expect(json).not.toContain(ENTRY)
    expect(json).not.toContain('otp')
  })
})

describe('revokeUseOnlyShare', () => {
  it('records revoked_at and advances revision without restoring a recipient DEK', () => {
    const created = createUseOnlyShare({
      share_id: SHARE,
      owner_user_id: OWNER,
      recipient_user_id: RECIPIENT,
      scope_kind: 'entry',
      scope_root_id: ENTRY,
      created_at: NOW,
      entries: [draft()],
      keys: [],
    })
    const revoked = revokeUseOnlyShare(created.share, LATER)
    expect(revoked.revoked_at).toBe(LATER)
    expect(revoked.revision).toBe(2)
    expect(catalogAfterRevoke(created.catalog, revoked)[0]?.usable).toBe(false)
    expect(hasRecipientItemDek(created.keys, ENTRY, RECIPIENT)).toBe(false)
  })
})

describe('projectUseOnlyShare', () => {
  const CHILD_A = '77777777-7777-4777-8777-777777777777'
  const CHILD_B = '88888888-8888-4888-8888-888888888888'
  const FOLDER = '66666666-6666-4666-8666-666666666666'

  it('adds a later HTTPS descendant under a live folder share with an opaque entry_ref', () => {
    const created = createUseOnlyShare({
      share_id: SHARE,
      owner_user_id: OWNER,
      recipient_user_id: RECIPIENT,
      scope_kind: 'folder',
      scope_root_id: FOLDER,
      created_at: NOW,
      entries: [draft({ entry_id: CHILD_A, display_title: '子1' })],
      keys: [],
    })
    const ledger = ledgerFromCreated(created, NOW)
    const projected = projectUseOnlyShare(ledger, [
      draft({ entry_id: CHILD_A, display_title: '子1' }),
      draft({ entry_id: CHILD_B, display_title: '子2' }),
    ], LATER)
    expect(projected.added).toHaveLength(1)
    expect(projected.record.catalog).toHaveLength(2)
    expect(projected.added[0]?.entry_ref).not.toBe(CHILD_B)
    expect(projected.added[0]?.display_title).toBe('子2')
    expect(JSON.stringify(projected.added[0])).not.toMatch(/password|username|totp|entry_id/i)
    expect(projected.record.share.revision).toBe(2)
    expect(projected.record.lastUsedAt).toBe(LATER)
  })

  it('adds 0 rows when the share is revoked or scoped to a single entry', () => {
    const entryShare = ledgerFromCreated(createUseOnlyShare({
      share_id: SHARE,
      owner_user_id: OWNER,
      recipient_user_id: RECIPIENT,
      scope_kind: 'entry',
      scope_root_id: ENTRY,
      created_at: NOW,
      entries: [draft()],
      keys: [],
    }), NOW)
    expect(projectUseOnlyShare(entryShare, [draft(), draft({ entry_id: CHILD_B })], LATER).added).toHaveLength(0)

    const folder = createUseOnlyShare({
      share_id: SHARE,
      owner_user_id: OWNER,
      recipient_user_id: RECIPIENT,
      scope_kind: 'folder',
      scope_root_id: FOLDER,
      created_at: NOW,
      entries: [draft({ entry_id: CHILD_A, display_title: '子1' })],
      keys: [],
    })
    const revoked = revokeUseOnlyShare(folder.share, LATER)
    const revokedLedger = { ...ledgerFromCreated(folder, NOW), share: revoked, revokedAt: revoked.revoked_at }
    expect(projectUseOnlyShare(revokedLedger, [
      draft({ entry_id: CHILD_A, display_title: '子1' }),
      draft({ entry_id: CHILD_B, display_title: '子2' }),
    ], LATER).added).toHaveLength(0)
  })
})
