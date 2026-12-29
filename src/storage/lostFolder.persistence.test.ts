import 'fake-indexeddb/auto'
import { expect, it } from 'vitest'
import { generateKeyFile } from '../core'
import { draftToEntry, planEntrySave } from '../features/vault/entryDraft'
import type { EntryDraft, VaultEntry } from '../features/vault/types'
import { createLocalVault, saveLocalEntry, saveLocalVault, unlockLocalVault } from './vaultPersistence'

const draft = (values: Partial<EntryDraft>): EntryDraft => ({
  kind: 'login', title: 'Item', url: '', username: '', password: '', parentId: null, space: 'personal', tags: '',
  description: '', environment: 'other', ownerLabel: '', favorite: false, ...values,
})

it('shows an item whose folder record is gone at the top level, and lets it be saved', async () => {
  const passphrase = crypto.randomUUID(), key = await generateKeyFile()
  const created = await createLocalVault(passphrase, key)
  const folder = draftToEntry(draft({ kind: 'group', title: 'Folder' }))
  const item = draftToEntry(draft({ parentId: folder.id }))
  const withFolder = await saveLocalVault([folder, item], created)
  await saveLocalVault([item], withFolder)

  const opened = await unlockLocalVault(passphrase, key)
  const [shown] = opened.entries
  expect(shown).toMatchObject({ id: item.id, parentId: null })
  const used: VaultEntry = { ...shown!, updatedAt: new Date().toISOString() }
  await saveLocalEntry([used], opened.session, used)

  expect((await unlockLocalVault(passphrase, key)).entries).toMatchObject([{ id: item.id, parentId: null }])
})

it('keeps items in the folder they are in while the folder exists', async () => {
  const passphrase = crypto.randomUUID(), key = await generateKeyFile()
  const created = await createLocalVault(passphrase, key)
  const folder = draftToEntry(draft({ kind: 'group', title: 'Folder' }))
  const item = draftToEntry(draft({ parentId: folder.id }))
  await saveLocalVault([folder, item], created)
  const { entries } = await unlockLocalVault(passphrase, key)
  expect(entries.find(entry => entry.id === item.id)?.parentId).toBe(folder.id)
})

it('does not move a folder to the other vault while items are still in it', () => {
  const folder = draftToEntry(draft({ kind: 'group', title: 'Folder' }))
  const item = draftToEntry(draft({ parentId: folder.id }))
  const move = draft({ id: folder.id, kind: 'group', title: 'Folder', space: 'shared' })
  expect(planEntrySave([folder, item], move, 'personal')).toEqual({ status: 'folder-not-empty' })
  expect(planEntrySave([folder], move, 'personal').status).toBe('ready')
  expect(planEntrySave([folder, item], { ...move, space: 'personal', title: 'Renamed' }, 'personal').status).toBe('ready')
})
