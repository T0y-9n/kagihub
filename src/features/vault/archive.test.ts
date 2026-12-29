import { expect, it } from 'vitest'
import type { VaultEntry } from './types'
import { activeVaultEntries } from './types'

function item(id: string, archived?: boolean): VaultEntry {
  return { id, parentId: null, kind: 'login', title: id, description: '', environment: 'cloud', ownerLabel: '',
    url: '', fields: [], tags: [], favorite: true, updatedAt: new Date().toISOString(), space: 'personal', archived }
}

it('keeps archived favorites out of daily lists and restores them when unarchived', () => {
  const archived = item('archived', true)
  const active = item('active')
  expect(activeVaultEntries([archived, active]).map(entry => entry.id)).toEqual([active.id])
  expect(activeVaultEntries([{ ...archived, archived: false }, active]).map(entry => entry.id)).toEqual([archived.id, active.id])
})
