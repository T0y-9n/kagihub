import { describe, expect, it } from 'vitest'
import { createUseOnlyShare, ledgerFromCreated, parseUseOnlyCatalogEntryV1, parseUseOnlyLedger, projectUseOnlyShare, toUseOnlyLedgerSettings } from '../core/useOnlySharing'
import { rebaseOnPublishedUseOnlyState } from './useOnlyProjection'

const now = '2026-11-27T15:00:00.000Z'

function draft(title: string) {
  return { entry_id: crypto.randomUUID(), display_title: title, category_path: '', allowed_origins: ['https://site.example.test'] }
}

function published() {
  const created = createUseOnlyShare({ owner_user_id: '11111111-1111-4111-8111-111111111111',
    recipient_user_id: '22222222-2222-4222-8222-222222222222', scope_kind: 'folder',
    scope_root_id: crypto.randomUUID(), created_at: now, entries: [draft('A')], keys: [] })
  return { ...ledgerFromCreated(created, now), publishState: 'published' as const }
}

describe('a share whose last append reached the server but not this vault', () => {
  it('moves past the server revision and keeps every reference the server already has', () => {
    const local = published()
    const [first, second] = [draft('B'), draft('C')]
    const drafts = [{ ...local.catalog[0]!, entry_id: local.bindings[0]!.entry_id }, first, second]
    // The earlier attempt: accepted by the server, then lost here because saving the vault failed.
    const accepted = projectUseOnlyShare(local, drafts, now)
    const serverRefs = accepted.record.catalog.map((row) => row.entry_ref)
    const server = { revision: accepted.record.share.revision, entryRefs: serverRefs }

    const retry = projectUseOnlyShare(local, drafts.slice(0, 2), now)
    expect(retry.record.catalog.map((row) => row.entry_ref)).not.toEqual(expect.arrayContaining(serverRefs))
    const rebased = rebaseOnPublishedUseOnlyState(retry.record, retry.added, server)

    expect(rebased.share.revision).toBe(server.revision + 1)
    expect(rebased.catalog.map((row) => row.entry_ref).sort()).toEqual([...serverRefs].sort())
    const added = rebased.bindings.find((row) => row.entry_id === first.entry_id)!
    expect(rebased.catalog.find((row) => row.entry_ref === added.entry_ref)).toMatchObject({ display_title: 'B', usable: true })
    expect(rebased.catalog.filter((row) => !row.usable)).toHaveLength(1)
    expect(rebased.catalog.every((row) => parseUseOnlyCatalogEntryV1(row) !== null)).toBe(true)
    // The ledger drops a record it cannot read back, which would lose the share for good.
    expect(parseUseOnlyLedger(toUseOnlyLedgerSettings([rebased]))).toHaveLength(1)
  })

  it('changes only the revision when no reference was lost', () => {
    const local = published()
    const rebased = rebaseOnPublishedUseOnlyState(local, [], { revision: 7, entryRefs: local.catalog.map((row) => row.entry_ref) })
    expect(rebased).toEqual({ ...local, share: { ...local.share, revision: 8 } })
  })
})
