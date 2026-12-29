import { describe, expect, it } from 'vitest'
import { decryptVaultEnvelope, encryptVaultDocument, generateSpaceDek, mergeSettings, type VaultDocument } from '../../core'
import { documentFor, viewEntriesFromDocument } from '../../storage/vaultPersistence'
import {
  SAVED_SEARCH_LIMIT,
  addSavedSearch,
  moveSavedSearch,
  removeSavedSearch,
  renameSavedSearch,
  savedSearchesFromSettings,
  savedSearchesSettings,
  type SavedSearch,
} from './savedSearches'

function saved(count: number): SavedSearch[] {
  let list: SavedSearch[] = []
  for (let index = 0; index < count; index += 1) list = addSavedSearch(list, `検索${index}`, `tag:銀行${index}`, `saved-${index}`)
  return list
}

describe('saved searches', () => {
  it('saves the current query under a name and keeps the order of saving', () => {
    const list = addSavedSearch(addSavedSearch([], '弱い銀行', 'tag:銀行 -color:赤 is:weak', 'a'), '共有の SSH', 'space:共有 has:ssh', 'b')

    expect(list).toEqual([
      { id: 'a', name: '弱い銀行', query: 'tag:銀行 -color:赤 is:weak' },
      { id: 'b', name: '共有の SSH', query: 'space:共有 has:ssh' },
    ])
  })

  it('uses the query as the name when the name is left blank and refuses an empty query', () => {
    expect(addSavedSearch([], '   ', ' tag:仕事 ', 'a')[0]).toEqual({ id: 'a', name: 'tag:仕事', query: 'tag:仕事' })
    expect(() => addSavedSearch([], '空', '   ', 'b')).toThrow()
  })

  it('refuses the twenty-first saved search', () => {
    const full = saved(SAVED_SEARCH_LIMIT)

    expect(SAVED_SEARCH_LIMIT).toBe(20)
    expect(() => addSavedSearch(full, '21件目', 'is:favorite', 'over')).toThrow('20')
  })

  it('renames, removes and moves one saved search up and down', () => {
    const list = saved(3)

    expect(renameSavedSearch(list, 'saved-1', ' 新しい名前 ').map(item => item.name)).toEqual(['検索0', '新しい名前', '検索2'])
    expect(() => renameSavedSearch(list, 'saved-1', '  ')).toThrow()
    expect(removeSavedSearch(list, 'saved-1').map(item => item.id)).toEqual(['saved-0', 'saved-2'])
    expect(moveSavedSearch(list, 'saved-2', -1).map(item => item.id)).toEqual(['saved-0', 'saved-2', 'saved-1'])
    expect(moveSavedSearch(list, 'saved-0', 1).map(item => item.id)).toEqual(['saved-1', 'saved-0', 'saved-2'])
    expect(moveSavedSearch(list, 'saved-0', -1)).toEqual(list)
    expect(moveSavedSearch(list, 'saved-2', 1)).toEqual(list)
  })

  it('reads only well-formed records from settings, once per id, and drops none that two devices saved together', () => {
    const settings = {
      savedSearches: [
        { id: 'a', name: '一つ目', query: 'tag:a' },
        { id: 'a', name: '同じ id', query: 'tag:dup' },
        { id: 'b', name: '', query: 'tag:b' },
        { id: 'c', name: '空の語', query: '  ' },
        { id: 4, name: '数の id', query: 'tag:x' },
        'text',
        ...Array.from({ length: 25 }, (_, index) => ({ id: `raw-${index}`, name: `生${index}`, query: `tag:raw${index}` })),
      ],
    }

    const read = savedSearchesFromSettings(settings)

    expect(read[0]).toEqual({ id: 'a', name: '一つ目', query: 'tag:a' })
    expect(read[1]).toEqual({ id: 'b', name: 'tag:b', query: 'tag:b' })
    expect(read).toHaveLength(2 + 25)
    expect(savedSearchesFromSettings(undefined)).toEqual([])
    expect(savedSearchesFromSettings({ savedSearches: 'broken' })).toEqual([])
  })

  it('keeps the list inside the encrypted personal document through a later save that does not pass it', async () => {
    const at = '2026-12-02T01:00:00.000Z'
    const list = saved(2)
    const document: VaultDocument = {
      schemaVersion: 1, vaultId: 'vault-saved', spaceId: 'space-saved', name: '個人保管庫', createdAt: at, updatedAt: at,
      entries: [], tombstones: [], changes: [], settings: {},
    }
    const withSearches = documentFor('personal', [], document.spaceId, document, savedSearchesSettings(list))
    const dek = generateSpaceDek()
    const kdf = { name: 'argon2id' as const, salt: 'salt', userKekSalt: 'user-salt', memoryKiB: 8, iterations: 1, parallelism: 1 }
    const reopened = await decryptVaultEnvelope(await encryptVaultDocument(withSearches, dek, [], kdf), dek)
    const later = documentFor('personal', viewEntriesFromDocument(reopened, 'personal'), reopened.spaceId, reopened)

    expect(savedSearchesFromSettings(reopened.settings)).toEqual(list)
    expect(savedSearchesFromSettings(later.settings)).toEqual(list)
  })

  it('follows the existing settings merge: the local device list wins', () => {
    const local = savedSearchesSettings(saved(1))
    const remote = savedSearchesSettings(saved(3))

    expect(savedSearchesFromSettings(mergeSettings(local, remote))).toEqual(saved(1))
    expect(savedSearchesFromSettings(mergeSettings({}, remote))).toEqual(saved(3))
  })
})
