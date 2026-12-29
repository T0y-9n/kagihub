import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, expect, it } from 'vitest'
import {
  decryptVaultEnvelope, deriveUserKek, encryptVaultDocument, generateKeyFile, generateSpaceDek, mergeVaultDocuments,
  readKeyFileSecret, wrapSpaceKey, type VaultDocument,
} from '../../core'
import { VaultExportAuthenticationError } from '../export/vaultExport'
import { documentFor, viewEntriesFromDocument } from '../../storage/vaultPersistence'
import { draftToEntry } from './entryDraft'
import { confirmTravelModeChange } from './travelModeConfirm'
import type { EntryDraft, VaultEntry } from './types'

const at = '2026-12-02T09:30:00.000Z'

async function throughRealFile<T>(value: T): Promise<T> {
  const directory = await mkdtemp(join(tmpdir(), 'key-vault-travel-'))
  try {
    const file = join(directory, 'vault.json')
    await writeFile(file, JSON.stringify(value), 'utf8')
    return JSON.parse(await readFile(file, 'utf8')) as T
  } finally {
    await rm(directory, { recursive: true, force: true })
  }
}

function folderDraft(travelSafe: boolean): EntryDraft {
  return {
    kind: 'group', title: '旅行用', url: '', username: '', password: '', description: '', environment: 'local',
    ownerLabel: '', tags: '', favorite: false, parentId: null, space: 'personal', travelSafe,
  }
}

async function encryptAndOpen(entries: VaultEntry[], previous?: VaultDocument) {
  const document = documentFor('personal', entries, previous?.spaceId ?? crypto.randomUUID(), previous)
  const key = generateSpaceDek()
  try {
    const envelope = await throughRealFile(await encryptVaultDocument(document, key, [], {
      name: 'argon2id', salt: crypto.randomUUID(), userKekSalt: crypto.randomUUID(), memoryKiB: 19 * 1024, iterations: 2, parallelism: 1,
    }))
    const opened = await decryptVaultEnvelope(envelope, key)
    return { document: opened, entries: viewEntriesFromDocument(opened, 'personal') }
  } finally { key.fill(0) }
}

describe('the travel mark on a folder', () => {
  it('is set and cleared from the folder settings and kept only on folders', () => {
    const marked = draftToEntry(folderDraft(true))
    expect(marked.travelSafe).toBe(true)
    expect(draftToEntry(folderDraft(false), marked)).not.toHaveProperty('travelSafe')
    const loginDraft: EntryDraft = { ...folderDraft(true), kind: 'login', title: 'ログイン' }
    expect(draftToEntry(loginDraft)).not.toHaveProperty('travelSafe')
  })

  it('keeps its mark when a later edit does not touch it', () => {
    const marked = draftToEntry(folderDraft(true))
    const { travelSafe: _ignored, ...untouched } = folderDraft(true)
    expect(draftToEntry({ ...untouched, title: '名前だけ変更' }, marked).travelSafe).toBe(true)
  })

  it('survives a real encrypted save and reopen', async () => {
    const marked = { ...draftToEntry(folderDraft(true)), updatedAt: at }
    const opened = await encryptAndOpen([marked])
    expect(opened.entries[0]?.travelSafe).toBe(true)
    const plain = await encryptAndOpen([{ ...marked, travelSafe: undefined }])
    expect(plain.entries[0]).not.toHaveProperty('travelSafe')
  })

  it('is kept when another device renames the same folder', async () => {
    const base = (await encryptAndOpen([{ ...draftToEntry(folderDraft(false)), updatedAt: at }])).document
    const local = structuredClone(base)
    local.entries[0] = { ...local.entries[0]!, travelSafe: true, revision: 2 }
    const remote = structuredClone(base)
    remote.entries[0] = { ...remote.entries[0]!, title: '別の端末で改名', revision: 2 }
    const merged = mergeVaultDocuments(base, local, remote)
    expect(merged.hasConflicts).toBe(false)
    expect(merged.document.entries[0]).toMatchObject({ title: '別の端末で改名', travelSafe: true })
  })
})

describe('turning travel mode on or off asks for the vault password again', () => {
  it('changes nothing on a wrong password or key file and saves the choice after the real key derivation accepts it', async () => {
    const keyFile = await throughRealFile(await generateKeyFile())
    const keyFileSecret = await readKeyFileSecret(keyFile)
    const vaultPassphrase = `vault-${crypto.randomUUID()}`
    const derived = await deriveUserKek(vaultPassphrase, keyFileSecret, { memoryKiB: 19 * 1024, iterations: 2 })
    const userId = crypto.randomUUID(), vaultId = crypto.randomUUID()
    const dek = generateSpaceDek()
    const document: VaultDocument = {
      schemaVersion: 1, vaultId, spaceId: crypto.randomUUID(), name: '旅行の試験', createdAt: at, updatedAt: at,
      entries: [], tombstones: [], changes: [], settings: {},
    }
    const envelope = await throughRealFile(await encryptVaultDocument(document, dek, [await wrapSpaceKey(dek, derived.key, 'user', userId, vaultId)], derived.kdf))
    const saved: boolean[] = []
    const save = (on: boolean) => { saved.push(on) }

    await expect(confirmTravelModeChange({ passphrase: `wrong-${crypto.randomUUID()}`, keyFile, envelope, userId, next: true, save }))
      .rejects.toBeInstanceOf(VaultExportAuthenticationError)
    await expect(confirmTravelModeChange({ passphrase: vaultPassphrase, keyFile: await generateKeyFile(), envelope, userId, next: true, save }))
      .rejects.toBeInstanceOf(VaultExportAuthenticationError)
    expect(saved).toEqual([])

    await expect(confirmTravelModeChange({ passphrase: vaultPassphrase, keyFile, envelope, userId, next: true, save })).resolves.toBe(true)
    await expect(confirmTravelModeChange({ passphrase: vaultPassphrase, keyFile, envelope, userId, next: false, save })).resolves.toBe(false)
    expect(saved).toEqual([true, false])
    keyFileSecret.fill(0); derived.key.fill(0); dek.fill(0)
  })
})
