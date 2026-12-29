import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises'
import { join } from 'node:path'
import { isDeepStrictEqual } from 'node:util'
import { describe, expect, it } from 'vitest'
import * as core from './index'
import { draftToEntry } from '../features/vault/entryDraft'
import type { EntryDraft } from '../features/vault/types'
import { documentFor, viewEntriesFromDocument } from '../storage/vaultPersistence'

function loginDraft(): EntryDraft {
  const privateText = crypto.randomUUID()
  return {
    parentId: null, kind: 'login', title: '経費精算', space: 'personal',
    url: `https://Expenses.example/account/${privateText}?key=${privateText}#${privateText}`,
    username: crypto.randomUUID(), password: crypto.randomUUID(), description: privateText,
    environment: 'other', ownerLabel: privateText, tags: privateText, favorite: false,
    additionalFields: [{
      id: crypto.randomUUID(), label: privateText, purpose: 'text', value: privateText,
      sensitive: false, autofill: false,
    }],
  }
}

async function reopenEncryptedFile(document: core.VaultDocument) {
  const dek = core.generateSpaceDek()
  const user = await core.deriveUserKek(crypto.randomUUID(), await core.readKeyFileSecret(await core.generateKeyFile()))
  const wrapped = await core.wrapSpaceKey(dek, user.key, 'user', crypto.randomUUID(), document.vaultId)
  const envelope = await core.encryptVaultDocument(document, dek, [wrapped], user.kdf)
  const directory = await mkdtemp(join(process.cwd(), '.search-metadata-'))
  try {
    const file = join(directory, 'vault.json')
    await writeFile(file, JSON.stringify(envelope))
    return await core.decryptVaultEnvelope(JSON.parse(await readFile(file, 'utf8')), dek)
  } finally {
    dek.fill(0)
    user.key.fill(0)
    await rm(directory, { recursive: true, force: true })
  }
}

describe('search metadata on encrypted entries', () => {
  it('preserves explicit aliases and purpose through editing, encryption and reopening', async () => {
    const original = loginDraft()
    const declared = { searchAliases: ['経理'], searchPurpose: '経費申請' }
    const entry = draftToEntry({ ...original, ...declared })
    const space = crypto.randomUUID()
    const saved = documentFor('personal', [entry], space)
    const opened = await reopenEncryptedFile(saved)
    const view = viewEntriesFromDocument(opened, 'personal')[0]!
    // Only report a boolean on failure, even if private fields enter the result.
    expect(isDeepStrictEqual(view.searchAliases, ['経理'])).toBe(true)
    expect(view.searchPurpose === '経費申請').toBe(true)
    expect(isDeepStrictEqual(core.projectSearchMetadata(opened.entries[0]!), {
      title: '経費精算', aliases: ['経理'], purpose: '経費申請', hosts: ['expenses.example'],
    })).toBe(true)
    const ordinaryEdit = draftToEntry({ ...original, title: '経費' }, view)
    expect(isDeepStrictEqual(ordinaryEdit.searchAliases, ['経理'])).toBe(true)
    expect(ordinaryEdit.searchPurpose === '経費申請').toBe(true)
    const cleared = draftToEntry({ ...original, searchAliases: [], searchPurpose: '' }, view)
    const updated = documentFor('personal', [cleared], space, opened)
    expect(updated.entries[0]!.revision).toBe(opened.entries[0]!.revision + 1)
    expect(updated.changes.at(-1)?.type).toBe('update')
    expect(isDeepStrictEqual(core.projectSearchMetadata(updated.entries[0]!), {
      title: '経費精算', aliases: [], purpose: '', hosts: ['expenses.example'],
    })).toBe(true)
  })

  it('projects only declared text and HTTP(S) hostnames, including for a legacy vault', async () => {
    const draft = loginDraft()
    const urls = [
      draft.url, 'https://expenses.example:8443/settings', 'https://PAY.example/private',
      (() => { const url = new URL('https://other.example/private'); url.username = crypto.randomUUID(); url.password = crypto.randomUUID(); return url.href })(), 'file:///private', 'broken',
    ]
    draft.urlRules = urls.map(url => ({ id: crypto.randomUUID(), url, mode: 'exact' }))
    const entry = draftToEntry(draft)
    const original = documentFor('personal', [entry], crypto.randomUUID())
    const opened = await reopenEncryptedFile(original)
    const legacy = opened.entries[0]!
    expect(typeof core.projectSearchMetadata).toBe('function')
    const allowed = { title: '経費精算', aliases: [], purpose: '', hosts: ['expenses.example', 'pay.example'] }
    // A regression must not print the private fields in the test report.
    expect(isDeepStrictEqual(core.projectSearchMetadata(legacy), allowed)).toBe(true)
    expect(core.projectSearchMetadata({ ...legacy, kind: 'group' }) === null).toBe(true)
    const resaved = documentFor('personal', viewEntriesFromDocument(opened, 'personal'), opened.spaceId, opened)
    expect(JSON.stringify(resaved) === JSON.stringify(opened)).toBe(true)
  })

  it('keeps concurrent label and alias edits and detects conflicting edits to the same alias list', () => {
    const draft = loginDraft()
    const entry = draftToEntry(draft)
    const base = documentFor('personal', [entry], crypto.randomUUID())
    const changed = (change: Partial<EntryDraft>) => documentFor('personal',
      [draftToEntry({ ...draft, ...change }, entry)], base.spaceId, base)
    const aliasEdit = changed({ searchAliases: ['経理'], searchPurpose: '申請' })
    const merged = core.mergeVaultDocuments(base, changed({ title: '精算' }), aliasEdit)
    expect(merged.hasConflicts).toBe(false)
    expect(isDeepStrictEqual(merged.document.entries[0]?.searchAliases, ['経理'])).toBe(true)
    expect(merged.document.entries[0]?.searchPurpose === '申請').toBe(true)
    expect(core.mergeVaultDocuments(base, changed({ searchAliases: ['会計'] }), aliasEdit).hasConflicts).toBe(true)
  })
})
