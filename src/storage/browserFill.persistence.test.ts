import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { afterEach, describe, expect, it } from 'vitest'
import { decryptVaultEnvelope, encryptVaultDocument, generateSpaceDek } from '../core/crypto'
import { documentFor, viewEntriesFromDocument } from './vaultPersistence'
import { draftToEntry } from '../features/vault/entryDraft'

const paths: string[] = []

afterEach(async () => {
  await Promise.all(paths.splice(0).map(path => rm(path, { recursive: true, force: true })))
})

describe('browser fill preference persistence', () => {
  it('keeps the optional preference through an encrypted file and opens an older entry without it', async () => {
    const folder = await mkdtemp(join(tmpdir(), 'key-vault-browser-fill-'))
    paths.push(folder)
    const at = '2026-12-02T00:00:00.000Z'
    const older = documentFor('personal', [{
      id: 'old-login', parentId: null, kind: 'login', title: '古い項目', description: '', environment: 'other', ownerLabel: '',
      url: '', fields: [], tags: [], favorite: false, createdAt: at, updatedAt: at, space: 'personal',
    }], crypto.randomUUID())
    const oldView = viewEntriesFromDocument(older, 'personal')
    expect(oldView[0]).not.toHaveProperty('browserFill')

    const prior = oldView[0]!
    const blankSecret = ''
    // An earlier build of this editor could add autoSubmit; saving must not carry it.
    const storedByEarlierBuild = { mode: 'exactHost' as const, autoSubmit: true }
    const edited = draftToEntry({
      id: prior.id, parentId: prior.parentId, kind: prior.kind, title: prior.title, url: prior.url, username: '', password: blankSecret,
      browserFill: storedByEarlierBuild, description: prior.description, environment: prior.environment,
      ownerLabel: prior.ownerLabel, tags: '', favorite: prior.favorite, space: prior.space,
    }, prior)
    const document = documentFor('personal', [edited], older.spaceId, older)
    const dek = generateSpaceDek()
    const envelope = await encryptVaultDocument(document, dek, [], {
      name: 'argon2id', salt: 'salt', userKekSalt: 'user-salt', memoryKiB: 8, iterations: 1, parallelism: 1,
    })
    const file = join(folder, 'vault.kv')
    await writeFile(file, JSON.stringify(envelope), 'utf8')
    const reopenedEnvelope = JSON.parse(await readFile(file, 'utf8'))
    const reopened = viewEntriesFromDocument(await decryptVaultEnvelope(reopenedEnvelope, dek), 'personal')

    expect(reopened[0]?.browserFill).toEqual({ mode: 'exactHost' })
  })
})
