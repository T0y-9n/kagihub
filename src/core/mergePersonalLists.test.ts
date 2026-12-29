import { expect, it } from 'vitest'
import { mergeRestoredServerDocuments, mergeVaultDocuments } from './merge'
import type { VaultDocument, VaultSettings } from './index'

const doc = (settings: VaultSettings): VaultDocument => ({
  schemaVersion: 1, vaultId: 'vault-a', spaceId: 'space-a', name: 'Personal',
  createdAt: '2026-12-01T00:00:00.000Z', updatedAt: '2026-12-01T00:00:00.000Z',
  entries: [], tombstones: [], changes: [], settings,
})
const search = (id: string, name = id) => ({ id, name, query: `tag:${id}` })
const merge = (base: VaultSettings, local: VaultSettings, remote: VaultSettings) =>
  mergeVaultDocuments(doc(base), doc(local), doc(remote)).document.settings

it('keeps the searches saved on both devices', () => {
  const merged = merge({ savedSearches: [search('a')] },
    { savedSearches: [search('a'), search('here')] }, { savedSearches: [search('a'), search('there')] })
  expect(merged.savedSearches).toEqual([search('a'), search('here'), search('there')])
})

it('keeps a search removed on one device removed, and takes a rename made on the other', () => {
  const base = { savedSearches: [search('a'), search('b')] }
  expect(merge(base, { savedSearches: [search('b')] }, { savedSearches: [search('a'), search('b', 'renamed')] }).savedSearches)
    .toEqual([search('b', 'renamed')])
  expect(merge(base, base, { savedSearches: [search('b')] }).savedSearches).toEqual([search('b')])
})

it('takes the order changed on the other device when this one left it alone', () => {
  const base = { savedSearches: [search('a'), search('b')] }
  expect(merge(base, base, { savedSearches: [search('b'), search('a')] }).savedSearches).toEqual([search('b'), search('a')])
})

it('keeps the later use of each item from either device', () => {
  const merged = merge({}, { recentUse: { one: '2026-12-03T00:00:00.000Z', two: '2026-12-01T00:00:00.000Z' } },
    { recentUse: { two: '2026-12-05T00:00:00.000Z', three: '2026-12-02T00:00:00.000Z' } })
  expect(merged.recentUse).toEqual({
    one: '2026-12-03T00:00:00.000Z', two: '2026-12-05T00:00:00.000Z', three: '2026-12-02T00:00:00.000Z',
  })
})

it('keeps the tag colors chosen on both devices, and a color removed on one stays removed', () => {
  const merged = merge({ tagColors: { shared: { old: 'red' }, personal: { x: 'red' } } },
    { tagColors: { shared: { old: 'red', here: 'blue' }, personal: {} } },
    { tagColors: { shared: { old: 'green', there: 'red' }, personal: { x: 'red' } } })
  expect(merged.tagColors).toEqual({ shared: { old: 'green', here: 'blue', there: 'red' }, personal: {} })
})

it('adds none of these settings when neither device has them', () => {
  expect(merge({}, { theme: 'dark' }, {})).toEqual({ theme: 'dark' })
})

it('keeps a tag color removed here removed, and one chosen after the backup, when the server was put back', () => {
  const colors = (personal: Record<string, string>) => doc({ tagColors: { personal, shared: {} } })
  const merged = mergeRestoredServerDocuments(colors({ old: 'red', gone: 'blue' }), colors({ old: 'red', after: 'green' }), colors({ old: 'red', gone: 'blue' }))
  expect(merged.document.settings.tagColors).toEqual({ personal: { old: 'red', after: 'green' }, shared: {} })
})

it('keeps a search made after the backup, and a removed one removed, when the server was put back', () => {
  const merged = mergeRestoredServerDocuments(doc({ savedSearches: [search('old'), search('gone'), search('after')] }),
    doc({ savedSearches: [search('old'), search('after')] }), doc({ savedSearches: [search('old'), search('gone')] }))
  expect(merged.document.settings.savedSearches).toEqual([search('old'), search('after')])
})
