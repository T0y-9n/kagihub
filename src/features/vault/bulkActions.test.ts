import { describe, expect, it } from 'vitest'
import { draftToEntry } from './entryDraft'
import { applyBulkFavorite, applyBulkOrganize } from './bulkActions'

const password = ''
const common = { description: '', environment: 'other' as const, ownerLabel: '', tags: '', favorite: false, space: 'personal' as const }
const group = draftToEntry({ ...common, kind: 'group', title: '移動先', url: '', username: '', password, parentId: null })
const first = draftToEntry({ ...common, kind: 'login', title: '第一項目', url: 'https://first.test/', username: '利用者一', password, parentId: null })
const second = draftToEntry({ ...common, kind: 'login', title: '第二項目', url: 'https://second.test/', username: '利用者二', password, parentId: null })
const untouched = draftToEntry({ ...common, kind: 'login', title: '対象外', url: 'https://outside.test/', username: '利用者三', password, parentId: null })
const entries = [group, first, second, untouched]
const selected = new Set([first.id, second.id])
const now = '2026-12-02T01:00:00.000Z'

describe('bulk organization', () => {
  it('moves every selected entry through the organize rules', () => {
    const sameIdInShared = { ...first, space: 'shared' as const }
    const result = applyBulkOrganize([...entries, sameIdInShared], selected, 'personal', { type: 'move', parentId: group.id }, now)
    expect(result.changed).toBe(2)
    expect(result.rejected).toEqual([])
    expect(result.entries.filter(entry => entry.space === 'personal' && selected.has(entry.id)).every(entry => entry.parentId === group.id)).toBe(true)
    expect(result.entries.find(entry => entry.id === untouched.id)).toBe(untouched)
    expect(result.entries.find(entry => entry === sameIdInShared)?.parentId).toBeNull()
  })

  it('adds and removes one tag without replacing the other tags', () => {
    const tagged = applyBulkOrganize(entries, selected, 'personal', { type: 'add-tag', tag: '確認中' }, now)
    expect(tagged.changed).toBe(2)
    expect(tagged.entries.filter(entry => selected.has(entry.id)).every(entry => entry.tags.includes('確認中'))).toBe(true)

    const removed = applyBulkOrganize(tagged.entries, selected, 'personal', { type: 'remove-tag', tag: '確認中' }, now)
    expect(removed.changed).toBe(2)
    expect(removed.entries.filter(entry => selected.has(entry.id)).every(entry => !entry.tags.includes('確認中'))).toBe(true)
  })
})

it('changes the favorite state only for selected entries in the visible vault', () => {
  const sameIdInShared = { ...first, space: 'shared' as const }
  const result = applyBulkFavorite([...entries, sameIdInShared], selected, 'personal', true, now)
  expect(result.changed).toBe(2)
  expect(result.entries.filter(entry => entry.space === 'personal' && selected.has(entry.id)).every(entry => entry.favorite)).toBe(true)
  expect(result.entries.find(entry => entry.id === untouched.id)).toBe(untouched)
  expect(result.entries.find(entry => entry === sameIdInShared)?.favorite).toBe(false)
})

describe('bulk archive', () => {
  it('archives the selected items in this space, leaves groups alone and says why', async () => {
    const { applyBulkArchive } = await import('./bulkActions')
    const sameIdInShared = { ...first, space: 'shared' as const }
    const result = applyBulkArchive([...entries, sameIdInShared], new Set([group.id, first.id, second.id]), 'personal', true, now)
    expect(result.changed).toBe(2)
    expect(result.rejected).toEqual([{ id: group.id, reason: 'グループはアーカイブできません' }])
    expect(result.entries.filter(entry => entry.space === 'personal' && entry.archived).map(entry => entry.id).sort()).toEqual([first.id, second.id].sort())
    expect(result.entries.find(entry => entry === sameIdInShared)?.archived).toBeUndefined()
    expect(result.entries.find(entry => entry.id === first.id && entry.space === 'personal')?.updatedAt).toBe(now)
  })

  it('brings archived items back without touching ones that are already live', async () => {
    const { applyBulkArchive } = await import('./bulkActions')
    const archivedFirst = { ...first, archived: true }
    const result = applyBulkArchive([group, archivedFirst, second, untouched], selected, 'personal', false, now)
    expect(result.changed).toBe(1)
    expect(result.entries.find(entry => entry.id === first.id)?.archived).toBe(false)
    expect(result.entries.find(entry => entry.id === second.id)).toBe(second)
  })
})

describe('bulk tags on items with tags from an import', () => {
  const longTag = `取込元:${'長'.repeat(60)}`
  const many = Array.from({ length: 14 }, (_, index) => `タグ${index}`)
  const tagged = [{ ...first, tags: [longTag] }, { ...second, tags: many }]

  it('adds and removes a tag beside long and numerous ones', () => {
    const added = applyBulkOrganize(tagged, selected, 'personal', { type: 'add-tag', tag: '確認中' }, now)
    expect(added.entries.map((entry) => entry.tags)).toEqual([[longTag, '確認中'], [...many, '確認中']])
    const removed = applyBulkOrganize(tagged, selected, 'personal', { type: 'remove-tag', tag: longTag }, now)
    expect(removed.entries.map((entry) => entry.tags)).toEqual([[], many])
    expect(removed.changed).toBe(1)
  })

  it('still refuses a new tag that is too long', () => {
    expect(() => applyBulkOrganize(tagged, selected, 'personal', { type: 'add-tag', tag: '長'.repeat(25) }, now)).toThrow('長すぎます')
  })

  it('changes more items at once than one proposal may hold', () => {
    const lots = Array.from({ length: 2001 }, (_, index) => ({ ...first, id: `many-${index}` }))
    expect(applyBulkOrganize(lots, new Set(lots.map((entry) => entry.id)), 'personal', { type: 'add-tag', tag: '全部' }, now).changed).toBe(2001)
  })
})

describe('what a bulk action counts', () => {
  const withGroup = new Set([group.id, first.id, second.id])
  it('puts a tag on items only and counts only the ones that did not have it', () => {
    const already = entries.map(entry => entry.id === first.id ? { ...entry, tags: ['確認中'] } : entry)
    const result = applyBulkOrganize(already, withGroup, 'personal', { type: 'add-tag', tag: '確認中' }, now)
    expect(result.changed).toBe(1)
    expect(result.entries.find(entry => entry.id === group.id)?.tags).toEqual([])
    expect(applyBulkOrganize(result.entries, withGroup, 'personal', { type: 'add-tag', tag: '確認中' }, now)).toMatchObject({ changed: 0, rejected: [] })
  })
  it('takes a tag off a folder that an earlier version had put one on', () => {
    const tagged = entries.map(entry => entry.id === group.id ? { ...entry, tags: ['確認中'] } : entry)
    const result = applyBulkOrganize(tagged, withGroup, 'personal', { type: 'remove-tag', tag: '確認中' }, now)
    expect(result.changed).toBe(1)
    expect(result.entries.find(entry => entry.id === group.id)?.tags).toEqual([])
  })
  it('makes only items favorites, since the favorites list shows no folders', () => {
    const result = applyBulkFavorite(entries, withGroup, 'personal', true, now)
    expect(result.changed).toBe(2)
    expect(result.entries.find(entry => entry.id === group.id)?.favorite).toBe(false)
  })
})
