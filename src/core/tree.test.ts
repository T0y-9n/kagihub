import { describe, expect, it } from 'vitest'
import { getEntryPath, moveEntry, validateEntryTree } from './tree'
import type { VaultEntry } from './types'

function entry(id: string, title: string, parentId: string | null): VaultEntry {
  return {
    id, title, parentId, kind: 'group', urls: [], fields: [], tags: [], favorite: false,
    createdAt: '2026-08-14T00:00:00.000Z', updatedAt: '2026-08-14T00:00:00.000Z',
    updatedByDeviceId: 'device-a', revision: 1,
  }
}

describe('entry tree', () => {
  const entries = [entry('a', '顧客A', null), entry('b', '業務ポータル', 'a'), entry('c', 'n8n', 'b')]

  it('builds an unambiguous complete path at arbitrary depth', () => {
    expect(getEntryPath(entries, 'c')).toBe('顧客A / 業務ポータル / n8n')
  })

  it('moves an entry without mutating the source and increments its revision', () => {
    const moved = moveEntry(entries, 'c', 'a', { updatedAt: '2026-08-14T01:00:00.000Z', updatedByDeviceId: 'device-b' })
    expect(moved.find((item) => item.id === 'c')).toMatchObject({ parentId: 'a', revision: 2 })
    expect(entries[2]?.parentId).toBe('b')
  })

  it('rejects self-parenting, missing parents, and descendant moves', () => {
    expect(() => validateEntryTree([entry('a', 'A', 'a')])).toThrow(/own parent/)
    expect(() => validateEntryTree([entry('a', 'A', 'missing')])).toThrow(/Missing parent/)
    expect(() => moveEntry(entries, 'a', 'c')).toThrow(/cycle/)
  })
})
