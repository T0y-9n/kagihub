import { describe, expect, test } from 'vitest'
import { draftToEntry } from './entryDraft'
import { collectEntryTags, filterEntriesByTag, resolveEntryTag, toggleEntryTag } from './entryTags'
import type { EntryDraft, VaultEntry } from './types'

function entry(title: string, tags: string): VaultEntry {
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
    tags,
    favorite: false,
    space: 'personal',
  }
  return draftToEntry(draft)
}

describe('entry tags', () => {
  test('counts tags without distinguishing case or surrounding spaces and ignores empty tags', () => {
    const entries = [
      entry('一件目', ' 仕事, 重要, ,'),
      entry('二件目', '仕事,重要'),
      entry('三件目', 'WORK, work,   '),
      entry('四件目', 'work'),
    ]

    expect(collectEntryTags(entries)).toEqual([
      { label: 'WORK', count: 2 },
      { label: '仕事', count: 2 },
      { label: '重要', count: 2 },
    ])
  })

  test('sorts Japanese and Roman tags with the same Japanese collation as entry titles', () => {
    expect(collectEntryTags([
      entry('一件目', 'ベータ, Beta'),
      entry('二件目', 'さくら, alpha'),
    ]).map(tag => tag.label)).toEqual(['alpha', 'Beta', 'さくら', 'ベータ'])
  })

  test('keeps only entries carrying the selected tag with the same normalization', () => {
    const tagged = entry('対象', ' 仕 事, Important ')
    const sameTag = entry('表記違い', 'important')
    const other = entry('対象外', '個人')

    expect(filterEntriesByTag([tagged, sameTag, other], ' IMPORTANT ')).toEqual([tagged, sameTag])
    expect(filterEntriesByTag([tagged, sameTag, other], null)).toEqual([tagged, sameTag, other])
  })

  test('uses the canonical label and clears the tag when it is selected again', () => {
    const tags = [{ label: 'Important', count: 2 }]
    expect(toggleEntryTag(null, ' important ', tags)).toBe('Important')
    expect(toggleEntryTag('Important', 'IMPORTANT', tags)).toBeNull()
  })

  test('refreshes a selected label and clears it when no entry carries that tag', () => {
    expect(resolveEntryTag(' IMPORTANT ', [{ label: 'Important', count: 1 }])).toBe('Important')
    expect(resolveEntryTag('Important', [{ label: '仕事', count: 1 }])).toBeNull()
  })
})
