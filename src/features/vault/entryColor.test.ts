import { describe, expect, it } from 'vitest'
import { draftToEntry } from './entryDraft'
import { ENTRY_COLORS, entryColorDefinition, nearestEntryColor } from './entryColor'
import { entryMatchesSearchQuery } from './entrySearch'
import type { EntryDraft } from './types'

const base: EntryDraft = {
  parentId: null, kind: 'login', title: '色の項目', url: 'https://color.example.test/', username: 'color-user', password: '',
  description: '', environment: 'other', ownerLabel: '', tags: '', favorite: false, space: 'personal',
}

describe('item colors', () => {
  it('offers a fixed palette of eight named colors with #RRGGBB values', () => {
    expect(ENTRY_COLORS).toHaveLength(8)
    expect(new Set(ENTRY_COLORS.map(color => color.id)).size).toBe(8)
    for (const color of ENTRY_COLORS) expect(color.hex).toMatch(/^#[0-9A-F]{6}$/)
    expect(entryColorDefinition('red')?.label).toBe('赤')
    expect(entryColorDefinition('no-such-color')).toBeUndefined()
  })

  it('maps every palette value back to itself and any KeePass color to the closest palette color', () => {
    for (const color of ENTRY_COLORS) expect(nearestEntryColor(color.hex)).toBe(color.id)
    expect(nearestEntryColor('#FF0000')).toBe('red')
    expect(nearestEntryColor('#ffc0c0')).toBe('red')
    expect(nearestEntryColor('#FF8000')).toBe('orange')
    expect(nearestEntryColor('#C0FFC0')).toBe('green')
    expect(nearestEntryColor('#0000FF')).toBe('blue')
    expect(nearestEntryColor('#F0F0F0')).toBe('gray')
    expect(nearestEntryColor('')).toBeUndefined()
    expect(nearestEntryColor('red')).toBeUndefined()
    expect(nearestEntryColor('#12345')).toBeUndefined()
  })

  it('sets, keeps and clears the color through the edit draft', () => {
    const colored = draftToEntry({ ...base, color: 'green' })
    expect(colored.color).toBe('green')
    const kept = draftToEntry({ ...base, id: colored.id, title: '名前だけ変えた' }, colored)
    expect(kept.color).toBe('green')
    const cleared = draftToEntry({ ...base, id: colored.id, color: '' }, colored)
    expect(cleared.color).toBeUndefined()
    const unknown = draftToEntry({ ...base, id: colored.id, color: 'not-a-palette-color' }, colored)
    expect(unknown.color).toBe('green')
  })

  it('finds items by color: with the Japanese name or the id, and excludes with -color:', () => {
    const red = draftToEntry({ ...base, title: '赤い項目', color: 'red' })
    const plain = draftToEntry({ ...base, title: '色なしの項目' })
    const all = [red, plain]
    expect(entryMatchesSearchQuery(red, 'color:赤', all)).toBe(true)
    expect(entryMatchesSearchQuery(red, 'color:red', all)).toBe(true)
    expect(entryMatchesSearchQuery(plain, 'color:赤', all)).toBe(false)
    expect(entryMatchesSearchQuery(red, '-color:赤', all)).toBe(false)
    expect(entryMatchesSearchQuery(plain, '-color:赤', all)).toBe(true)
    expect(entryMatchesSearchQuery(red, 'color:青', all)).toBe(false)
  })
})
