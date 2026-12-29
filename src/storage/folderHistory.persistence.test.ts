import 'fake-indexeddb/auto'
import { expect, it } from 'vitest'
import { generateKeyFile } from '../core'
import { draftToEntry, planEntrySave } from '../features/vault/entryDraft'
import type { EntryDraft, VaultEntry } from '../features/vault/types'
import {
  createLocalVault, readLocalEntryHistory, restoreLocalEntryVersion, saveLocalEntry, saveLocalVault, unlockLocalVault, type VaultSession,
} from './vaultPersistence'

const draft = (values: Partial<EntryDraft>): EntryDraft => ({
  kind: 'login', title: 'Item', url: '', username: '', password: '', parentId: null, space: 'personal', tags: '',
  description: '', environment: 'other', ownerLabel: '', favorite: false, ...values,
})
const passwordOf = (entry?: VaultEntry) => entry?.fields.find(field => field.purpose === 'password')?.value

async function save(rows: VaultEntry[], session: VaultSession, values: Partial<EntryDraft>) {
  const plan = planEntrySave(rows, draft(values), 'personal')
  if (plan.status !== 'ready') throw new Error(plan.status)
  return { rows: plan.entries, session: await saveLocalEntry(plan.entries, session, plan.saved) }
}

/** A login in `old` that an earlier release let the editor save as a folder inside `place`. */
async function loginSavedAsFolder() {
  const passphrase = crypto.randomUUID(), key = await generateKeyFile(), password = crypto.randomUUID()
  const old = draftToEntry(draft({ kind: 'group', title: 'Old' })), place = draftToEntry(draft({ kind: 'group', title: 'Place' }))
  const login = draftToEntry(draft({ title: 'Mail', username: 'user', password, parentId: old.id }))
  const others = Array.from({ length: 30 }, (_, index) =>
    draftToEntry(draft({ title: `Other ${index}`, username: `user ${index}`, password: crypto.randomUUID(), parentId: index % 2 ? place.id : null })))
  const session = await saveLocalVault([old, place, login, ...others], await createLocalVault(passphrase, key))
  const changed = await save([old, place, login, ...others], session, { id: login.id, kind: 'group', title: 'Mail', parentId: place.id })
  return { passphrase, key, password, old, place, login, others, ...changed }
}

it('brings back the login and its password, and leaves every other item as it was', async () => {
  const vault = await loginSavedAsFolder()
  const before = (await unlockLocalVault(vault.passphrase, vault.key)).entries
  expect(before.find(entry => entry.id === vault.login.id)).toMatchObject({ kind: 'group', fields: [] })
  const [version] = await readLocalEntryHistory('personal', vault.login.id, vault.session)
  await restoreLocalEntryVersion('personal', vault.login.id, version!.id, vault.session)

  const opened = await unlockLocalVault(vault.passphrase, vault.key)
  const restored = opened.entries.find(entry => entry.id === vault.login.id)
  expect(restored).toMatchObject({ kind: 'login', parentId: vault.old.id })
  expect(passwordOf(restored)).toBe(vault.password)
  const rest = (rows: VaultEntry[]) => rows.filter(entry => entry.id !== vault.login.id)
  expect(rest(opened.entries)).toEqual(rest(before))
  expect((await readLocalEntryHistory('personal', vault.login.id, opened.session))[0]!.snapshot.kind).toBe('group')
})

it('keeps the item where it is now when the folder it was in is gone', async () => {
  const vault = await loginSavedAsFolder()
  const session = await saveLocalVault(vault.rows.filter(entry => entry.id !== vault.old.id), vault.session)
  const [version] = await readLocalEntryHistory('personal', vault.login.id, session)
  await restoreLocalEntryVersion('personal', vault.login.id, version!.id, session)
  const restored = (await unlockLocalVault(vault.passphrase, vault.key)).entries.find(entry => entry.id === vault.login.id)
  expect(restored?.parentId).toBe(vault.place.id)
  expect(passwordOf(restored)).toBe(vault.password)
})

it('does not turn a folder that holds items back into a login', async () => {
  const vault = await loginSavedAsFolder()
  const filled = await save(vault.rows, vault.session, { title: 'Inside', parentId: vault.login.id })
  const [version] = await readLocalEntryHistory('personal', vault.login.id, filled.session)
  await expect(restoreLocalEntryVersion('personal', vault.login.id, version!.id, filled.session)).rejects.toThrow('中に項目がある')
})

it('does not put a folder inside one of the folders it holds now', async () => {
  const passphrase = crypto.randomUUID(), key = await generateKeyFile()
  const outer = draftToEntry(draft({ kind: 'group', title: 'Outer' })), inner = draftToEntry(draft({ kind: 'group', title: 'Inner', parentId: outer.id }))
  let state = { rows: [outer, inner] as VaultEntry[], session: await saveLocalVault([outer, inner], await createLocalVault(passphrase, key)) }
  state = await save(state.rows, state.session, { id: inner.id, kind: 'group', title: 'Inner 2', parentId: null })
  state = await save(state.rows, state.session, { id: outer.id, kind: 'group', title: 'Outer', parentId: inner.id })
  const [version] = await readLocalEntryHistory('personal', inner.id, state.session)
  await restoreLocalEntryVersion('personal', inner.id, version!.id, state.session)
  const { entries } = await unlockLocalVault(passphrase, key)
  expect(entries.find(entry => entry.id === inner.id)).toMatchObject({ title: 'Inner', parentId: null })
})
