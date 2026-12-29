import 'fake-indexeddb/auto'
import { expect, it } from 'vitest'
import { generateKeyFile } from '../core'
import { draftToEntry } from '../features/vault/entryDraft'
import type { VaultEntry } from '../features/vault/types'
import { flushLocalActivity, createLocalVault, saveLocalVault, unlockLocalVault } from './vaultPersistence'
import { noteActivity } from '../features/vault/activityLog'
import { withPulledEntries } from './pulledEntries'

const item = (title: string): VaultEntry => draftToEntry({
  kind: 'login', title, url: '', username: '', password: '', parentId: null, space: 'personal', tags: '',
  description: '', environment: 'other', ownerLabel: '', favorite: false,
})

it('keeps an item a synchronization brought in when the background write runs before the next drawing', async () => {
  const passphrase = crypto.randomUUID(), key = await generateKeyFile()
  const created = await createLocalVault(passphrase, key)
  const here = item('here'), there = item('there')
  const opened = await saveLocalVault([here], created)
  // What the synchronization stored and hands back: the vault with the other device's item in it.
  const pulled = { session: await saveLocalVault([here, there], opened), entries: [here, there] }
  const open = { session: opened, entries: [here] }
  Object.assign(open, withPulledEntries(open.entries, pulled))

  noteActivity({ kind: 'copy', entryId: here.id, title: 'here', space: 'personal' } as never)
  expect(await flushLocalActivity(open.entries, open.session)).not.toBeNull()

  const titles = (await unlockLocalVault(passphrase, key)).entries.map(entry => entry.title).sort()
  expect(titles).toEqual(['here', 'there'])
})
