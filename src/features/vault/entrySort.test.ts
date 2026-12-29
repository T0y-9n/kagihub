import { describe, expect, test } from 'vitest'
import { draftToEntry } from './entryDraft'
import { readEntrySort, saveEntrySort, sortEntries, type EntrySort } from './entrySort'
import type { EntryDraft, VaultEntry } from './types'

function entry(title: string, values: { createdAt: string; updatedAt: string; lastUsedAt?: string }): VaultEntry {
  const draft: EntryDraft = {
    parentId: null,
    kind: 'login',
    title,
    url: '',
    username: crypto.randomUUID(),
    password: crypto.randomUUID(),
    description: '',
    environment: 'other',
    ownerLabel: '',
    tags: '',
    favorite: false,
    space: 'personal',
  }
  return { ...draftToEntry(draft), ...values }
}

describe('entry sorting', () => {
  test('sorts Japanese and Roman titles without distinguishing letter case', () => {
    const entries = [
      entry('さくら', { createdAt: '2001-01-01', updatedAt: '2001-01-02' }),
      entry('Beta', { createdAt: '2001-01-01', updatedAt: '2001-01-02' }),
      entry('alpha', { createdAt: '2001-01-01', updatedAt: '2001-01-02' }),
      entry('ベータ', { createdAt: '2001-01-01', updatedAt: '2001-01-02' }),
    ]

    expect(sortEntries(entries, 'title').map(item => item.title)).toEqual(['alpha', 'Beta', 'さくら', 'ベータ'])
    expect(entries.map(item => item.title)).toEqual(['さくら', 'Beta', 'alpha', 'ベータ'])
  })

  test.each<[EntrySort, Partial<Record<'createdAt' | 'updatedAt' | 'lastUsedAt', string>>, string]>([
    ['updated', { updatedAt: '2001-01-03' }, '更新が新しい'],
    ['created', { createdAt: '2001-01-03' }, '作成が新しい'],
    ['used', { lastUsedAt: '2001-01-03' }, '最近使った'],
  ])('%s sorts the newest timestamp first', (order, newer, newerTitle) => {
    const older = entry('古い', { createdAt: '2001-01-01', updatedAt: '2001-01-01', lastUsedAt: '2001-01-01' })
    const latest = entry(newerTitle, { createdAt: '2001-01-01', updatedAt: '2001-01-01', lastUsedAt: '2001-01-01', ...newer })

    expect(sortEntries([older, latest], order).map(item => item.title)).toEqual([newerTitle, '古い'])
  })

  test('an item saved before creation dates were kept sorts by its update date', () => {
    const { createdAt: _dropped, ...unknownCreation } = entry('作成日なし', { createdAt: '2001-01-01', updatedAt: '2001-01-02' })
    const known = entry('作成日あり', { createdAt: '2001-01-03', updatedAt: '2001-01-09' })

    expect(sortEntries([known, unknownCreation], 'created').map(item => item.title)).toEqual(['作成日あり', '作成日なし'])
  })

  test('puts entries without a confirmed use after entries that have one', () => {
    const unused = entry('未使用', { createdAt: '2001-01-01', updatedAt: '2001-01-02' })
    const used = entry('使用済み', { createdAt: '2001-01-01', updatedAt: '2001-01-02', lastUsedAt: '2001-01-01' })

    expect(sortEntries([unused, used], 'used').map(item => item.title)).toEqual(['使用済み', '未使用'])
  })

  test('breaks equal values by title and then id without moving favorites', () => {
    const first = { ...entry('同名', { createdAt: '2001-01-01', updatedAt: '2001-01-02' }), id: 'b', favorite: true }
    const second = { ...entry('同名', { createdAt: '2001-01-01', updatedAt: '2001-01-02' }), id: 'a' }
    const named = { ...entry('先頭', { createdAt: '2001-01-01', updatedAt: '2001-01-02' }), id: 'z' }

    expect(sortEntries([first, second, named], 'updated').map(item => item.id)).toEqual(['z', 'a', 'b'])
  })
})

describe('saved entry sorting', () => {
  test.each([null, '', 'unknown', 'TITLE'])('uses title for a missing or broken value: %s', value => {
    const storage = { getItem: () => value }
    expect(readEntrySort(storage)).toBe('title')
  })

  test.each<EntrySort>(['title', 'updated', 'created', 'used'])('reads and writes %s', value => {
    let saved = ''
    saveEntrySort(value, { setItem: (_key, next) => { saved = next } })
    expect(readEntrySort({ getItem: () => saved })).toBe(value)
  })
})

describe('groups in the list', () => {
  test('stay ahead of the items whatever the order, like folders in KeePass and Explorer', () => {
    const dates = { createdAt: '2001-01-01', updatedAt: '2001-01-02' }
    const group = (title: string, updatedAt: string): VaultEntry => ({ ...entry(title, dates), kind: 'group', updatedAt })
    const items = [
      entry('alpha', { createdAt: '2001-01-03', updatedAt: '2001-01-09', lastUsedAt: '2001-01-09' }),
      group('zulu', '2001-01-01'),
      entry('mike', dates),
      group('bravo', '2001-01-05'),
    ]
    const sorts: EntrySort[] = ['title', 'updated', 'created', 'used']
    for (const order of sorts) {
      const kinds = sortEntries(items, order).map((item) => item.kind === 'group')
      expect(kinds, order).toEqual([true, true, false, false])
    }
    expect(sortEntries(items, 'title').map((item) => item.title)).toEqual(['bravo', 'zulu', 'alpha', 'mike'])
    expect(sortEntries(items, 'updated').map((item) => item.title)).toEqual(['bravo', 'zulu', 'alpha', 'mike'])
  })
})
