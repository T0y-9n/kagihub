import { describe, expect, it } from 'vitest'
import { decryptVaultEnvelope, encryptVaultDocument, generateSpaceDek, type VaultDocument } from '../../core'
import { documentFor, viewEntriesFromDocument } from '../../storage/vaultPersistence'
import { draftToEntry } from './entryDraft'
import { sortEntries } from './entrySort'
import {
  RECENT_USE_LIMIT,
  entryLastUsedAt,
  lastUsedLabel,
  mergeRecentUse,
  recentUseFromSettings,
  recentUseSettings,
  recordRecentUse,
} from './recentUse'
import type { EntryDraft, VaultEntry } from './types'

function entry(title: string, values: Partial<VaultEntry> = {}): VaultEntry {
  const draft: EntryDraft = {
    parentId: null, kind: 'login', title, url: '', username: crypto.randomUUID(), password: crypto.randomUUID(),
    description: '', environment: 'other', ownerLabel: '', tags: '', favorite: false, space: 'personal',
  }
  return { ...draftToEntry(draft), createdAt: '2001-01-01T00:00:00.000Z', updatedAt: '2001-01-02T00:00:00.000Z', ...values }
}

function at(index: number): string {
  return new Date(Date.UTC(2026, 0, 1) + index * 60_000).toISOString()
}

describe('recent use map', () => {
  it('records the latest use of an item and keeps the later instant when an older one arrives', () => {
    const first = recordRecentUse(new Map(), 'a', at(2))
    const older = recordRecentUse(first, 'a', at(1))
    const newer = recordRecentUse(older, 'a', at(3))

    expect(first.get('a')).toBe(at(2))
    expect(older.get('a')).toBe(at(2))
    expect(newer.get('a')).toBe(at(3))
    expect(first.get('a')).toBe(at(2))
  })

  it('keeps at most the limit, dropping the oldest uses first', () => {
    let map: ReadonlyMap<string, string> = new Map()
    for (let index = 0; index < RECENT_USE_LIMIT + 3; index += 1) map = recordRecentUse(map, `id-${index}`, at(index))

    expect(RECENT_USE_LIMIT).toBe(500)
    expect(map.size).toBe(RECENT_USE_LIMIT)
    expect(map.has('id-0')).toBe(false)
    expect(map.has('id-2')).toBe(false)
    expect(map.has('id-3')).toBe(true)
    expect(map.get(`id-${RECENT_USE_LIMIT + 2}`)).toBe(at(RECENT_USE_LIMIT + 2))
  })

  it('reads only valid instants from settings and caps what it reads', () => {
    const raw: Record<string, unknown> = { good: at(5), broken: 'not-a-time', number: 12 }
    for (let index = 0; index < RECENT_USE_LIMIT + 10; index += 1) raw[`bulk-${index}`] = at(index)

    const map = recentUseFromSettings({ recentUse: raw })

    expect(map.size).toBe(RECENT_USE_LIMIT)
    expect(map.has('broken')).toBe(false)
    expect(map.has('number')).toBe(false)
    expect(map.has('bulk-0')).toBe(false)
    expect(recentUseFromSettings(undefined).size).toBe(0)
    expect(recentUseFromSettings({ recentUse: ['x'] }).size).toBe(0)
  })

  it('writes settings that read back to the same map', () => {
    const map = recordRecentUse(recordRecentUse(new Map(), 'a', at(1)), 'b', at(2))
    expect([...recentUseFromSettings(recentUseSettings(map))]).toEqual([...map])
  })

  it('merges two maps keeping the later use of each item', () => {
    const local = new Map([['a', at(5)], ['b', at(1)]])
    const remote = new Map([['a', at(2)], ['b', at(9)], ['c', at(3)]])

    const merged = mergeRecentUse(local, remote)

    expect(merged.get('a')).toBe(at(5))
    expect(merged.get('b')).toBe(at(9))
    expect(merged.get('c')).toBe(at(3))
  })

  it('takes the later of the item field and the personal map', () => {
    const map = new Map([['x', at(4)]])
    expect(entryLastUsedAt(entry('x', { id: 'x', lastUsedAt: at(1) }), map)).toBe(at(4))
    expect(entryLastUsedAt(entry('x', { id: 'x', lastUsedAt: at(7) }), map)).toBe(at(7))
    expect(entryLastUsedAt(entry('y', { id: 'y' }), map)).toBeUndefined()
  })

  it('labels the last use in days', () => {
    const now = new Date('2026-12-02T12:00:00.000Z')
    expect(lastUsedLabel('2026-12-02T11:00:00.000Z', now)).toBe('今日')
    expect(lastUsedLabel('2026-12-01T11:00:00.000Z', now)).toBe('1日前')
    expect(lastUsedLabel('2026-11-22T12:00:00.000Z', now)).toBe('10日前')
    expect(lastUsedLabel('2026-12-03T12:00:00.000Z', now)).toBe('今日')
  })
})

describe('recently used sort with the personal map', () => {
  it('orders by the map even when the items carry no lastUsedAt', () => {
    const old = entry('古い', { id: 'old' })
    const recent = entry('新しい', { id: 'recent' })
    const never = entry('未使用', { id: 'never' })
    const map = new Map([['old', at(1)], ['recent', at(9)]])

    expect(sortEntries([never, old, recent], 'used', map).map(item => item.id)).toEqual(['recent', 'old', 'never'])
  })
})

describe('recent use in the encrypted personal document', () => {
  it('reads the map back after encryption and does not show it in the envelope', async () => {
    const stamp = new Date().toISOString()
    const entryId = crypto.randomUUID()
    const map = recordRecentUse(new Map(), entryId, stamp)
    const document: VaultDocument = {
      schemaVersion: 1, vaultId: 'vault-recent', spaceId: 'space-recent', name: '個人保管庫', createdAt: stamp, updatedAt: stamp,
      entries: [], tombstones: [], changes: [], settings: {},
    }
    const withUse = documentFor('personal', [], document.spaceId, document, recentUseSettings(map))
    const dek = generateSpaceDek()
    const kdf = { name: 'argon2id' as const, salt: 'salt', userKekSalt: 'user-salt', memoryKiB: 8, iterations: 1, parallelism: 1 }
    const envelope = await encryptVaultDocument(withUse, dek, [], kdf)
    const reopened = await decryptVaultEnvelope(envelope, dek)
    const later = documentFor('personal', viewEntriesFromDocument(reopened, 'personal'), reopened.spaceId, reopened)

    expect(JSON.stringify(envelope)).not.toContain(entryId)
    expect(JSON.stringify(envelope)).not.toContain(stamp)
    expect(recentUseFromSettings(reopened.settings).get(entryId)).toBe(stamp)
    expect(recentUseFromSettings(later.settings).get(entryId)).toBe(stamp)
  })
})
