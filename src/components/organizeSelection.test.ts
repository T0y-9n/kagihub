import { expect, it } from 'vitest'
import { reviewChanges } from '../features/vault/organize'
import type { VaultEntry } from '../features/vault/types'
import { keysToSelectAtOnce } from './organizeSelection'

it('does not select a URL change, which would send the password to another site', () => {
  const entry: VaultEntry = {
    id: 'mail', parentId: null, kind: 'login', title: 'Mail', description: '', environment: 'other', ownerLabel: '',
    url: 'https://mail.example/', fields: [], tags: [], favorite: false, updatedAt: '2026-01-01T00:00:00.000Z', space: 'shared',
  }
  const items = reviewChanges([entry], { version: 1, space: 'shared', changes: [
    { op: 'set-url', id: 'mail', url: 'https://other.example/', reason: 'moved' },
    { op: 'rename', id: 'mail', title: 'Work mail', reason: 'clearer' },
    { op: 'note', id: 'mail', reason: 'look' },
  ] })
  expect(keysToSelectAtOnce(items)).toEqual([items[1]!.key])
})
