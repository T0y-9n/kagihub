import { renderToStaticMarkup } from 'react-dom/server'
import { describe, expect, it } from 'vitest'
import { SpaceMigrationDialog } from './SpaceMigrationDialog'
import { moveAllEntries } from '../features/vault/spaceMigration'
import type { VaultEntry } from '../features/vault/types'

function entry(id: string, space: 'shared' | 'personal', parentId: string | null = null): VaultEntry {
  return { id, parentId, kind: 'login', title: id, urls: [], fields: [], tags: [], favorite: false, space } as unknown as VaultEntry
}

describe('moveAllEntries', () => {
  it('moves every entry of one space and leaves the other space untouched', () => {
    const entries = [entry('a', 'shared'), entry('b', 'shared'), entry('c', 'personal')]
    const moved = moveAllEntries(entries, 'shared', 'personal')
    expect(moved.map((item) => item.space)).toEqual(['personal', 'personal', 'personal'])
    expect(entries.map((item) => item.space)).toEqual(['shared', 'shared', 'personal'])
  })

  it('keeps parent links intact because a whole space moves together', () => {
    const entries = [entry('group', 'shared'), entry('child', 'shared', 'group')]
    const moved = moveAllEntries(entries, 'shared', 'personal')
    expect(moved.find((item) => item.id === 'child')?.parentId).toBe('group')
    expect(moved.every((item) => item.space === 'personal')).toBe(true)
  })

  it('returns the same array when source and destination match', () => {
    const entries = [entry('a', 'shared')]
    expect(moveAllEntries(entries, 'shared', 'shared')).toBe(entries)
  })
})

describe('SpaceMigrationDialog', () => {
  it('shows the per-space counts and warns that shared is visible to staff', () => {
    const html = renderToStaticMarkup(
      <SpaceMigrationDialog entries={[entry('a', 'shared'), entry('b', 'shared'), entry('c', 'personal')]} onMove={() => {}} onPurgeHistory={() => {}} onClose={() => {}} />,
    )
    expect(html).toContain('スペースを一括で移す')
    expect(html).toContain('移行用・一時')
    expect(html).toContain('スタッフにも見えます')
    expect(html).toContain('先に、すべての端末を同期してください。')
    expect(html).toContain('2件')
    expect(html).toContain('1件')
  })

  it('keeps both move buttons disabled until the destination is confirmed', () => {
    const html = renderToStaticMarkup(
      <SpaceMigrationDialog entries={[entry('a', 'shared'), entry('b', 'personal')]} onMove={() => {}} onPurgeHistory={() => {}} onClose={() => {}} />,
    )
    // Two moves and two history deletions. None can be pressed until the confirmation box is checked.
    expect(html.match(/<button[^>]*disabled=""/g)?.length).toBe(4)
  })
})
