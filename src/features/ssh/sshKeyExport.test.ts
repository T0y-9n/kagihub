import { execFileSync } from 'node:child_process'
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, expect, it } from 'vitest'
import {
  deriveUserKek,
  encryptVaultDocument,
  generateKeyFile,
  generateSpaceDek,
  readKeyFileSecret,
  wrapSpaceKey,
  type VaultDocument,
} from '../../core'
import { itemFieldsFor, itemFieldValue } from '../vault/itemKinds'
import type { VaultEntry } from '../vault/types'
import { generateEd25519OpenSshKey, importOpenSshPrivateKey, type SshKeyMaterial } from './opensshKey'
import { createVerifiedSshKeyExport } from './sshKeyExport'

const at = '2026-12-02T04:00:00.000Z'

async function sshKeyEntry(title: string): Promise<VaultEntry> {
  return entryFor(title, await generateEd25519OpenSshKey(title))
}

/** The entry the import screen saves for a key. */
function entryFor(title: string, material: SshKeyMaterial): VaultEntry {
  return {
    id: crypto.randomUUID(), parentId: null, kind: 'ssh-key', title, description: '', environment: 'other', ownerLabel: '',
    url: '', tags: [], favorite: false, createdAt: at, updatedAt: at, space: 'shared',
    fields: itemFieldsFor('ssh-key', {
      'ssh-private-key': material.privateKey, 'ssh-public-key': material.publicKey,
      'ssh-fingerprint': material.fingerprint, 'ssh-key-type': material.keyType,
    }, []),
  } as VaultEntry
}

describe('SSH private key export', () => {
  it('refuses to export a key that was shared with this member, and still exports an owned one', async () => {
    const keyFile = await generateKeyFile()
    const keyFileSecret = await readKeyFileSecret(keyFile)
    const passphrase = `vault-${crypto.randomUUID()}`
    const derived = await deriveUserKek(passphrase, keyFileSecret, { memoryKiB: 19 * 1024, iterations: 2 })
    const userId = crypto.randomUUID(), vaultId = crypto.randomUUID(), spaceId = crypto.randomUUID()
    const dek = generateSpaceDek()
    const received = await sshKeyEntry('共有でもらった鍵')
    const owned = await sshKeyEntry('自分の鍵')
    const document: VaultDocument = {
      schemaVersion: 1, vaultId, spaceId, name: '共有を含む試験金庫', createdAt: at, updatedAt: at,
      entries: [], tombstones: [], changes: [], settings: { itemShares: [{
        id: crypto.randomUUID(), entryId: received.id, memberId: userId, memberLabel: '共有した人', createdAt: at,
        createdByDeviceId: crypto.randomUUID(), revokedAt: null, rotatedAt: null, accessMode: 'use_only',
      }] },
    }
    const wrapped = await wrapSpaceKey(dek, derived.key, 'user', userId, vaultId)
    const envelope = await encryptVaultDocument(document, dek, [wrapped], derived.kdf)

    await expect(createVerifiedSshKeyExport({ entry: received, passphrase, keyFile, envelope, userId })).rejects.toThrow('共有でもらった鍵は書き出せません')
    const ownedText = await createVerifiedSshKeyExport({ entry: owned, passphrase, keyFile, envelope, userId })
    expect((await importOpenSshPrivateKey(ownedText, '')).fingerprint).toBe(itemFieldValue(owned, 'ssh-fingerprint'))
    keyFileSecret.fill(0); derived.key.fill(0); dek.fill(0)
  })

  it('gives back a stored RSA key, with or without its own passphrase, exactly as it was imported', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'kv-ssh-export-'))
    const keyFile = await generateKeyFile()
    const keyFileSecret = await readKeyFileSecret(keyFile)
    const passphrase = `vault-${crypto.randomUUID()}`
    const derived = await deriveUserKek(passphrase, keyFileSecret, { memoryKiB: 19 * 1024, iterations: 2 })
    const userId = crypto.randomUUID(), vaultId = crypto.randomUUID(), dek = generateSpaceDek()
    const document: VaultDocument = { schemaVersion: 1, vaultId, spaceId: crypto.randomUUID(), name: 'RSA', createdAt: at, updatedAt: at,
      entries: [], tombstones: [], changes: [], settings: {} }
    const envelope = await encryptVaultDocument(document, dek, [await wrapSpaceKey(dek, derived.key, 'user', userId, vaultId)], derived.kdf)
    const run = (args: string[]) => execFileSync('ssh-keygen', args, { encoding: 'utf8', windowsHide: true }).trim()
    try {
      for (const keyPassphrase of ['', `key-${crypto.randomUUID()}`]) {
        const source = join(dir, keyPassphrase ? 'locked' : 'open')
        run(['-q', '-t', 'rsa', '-b', '2048', '-N', keyPassphrase, '-C', 'rsa', '-f', source])
        const text = readFileSync(source, 'utf8')
        const entry = entryFor('RSA', await importOpenSshPrivateKey(text, keyPassphrase))
        await expect(createVerifiedSshKeyExport({ entry, passphrase: 'wrong', keyFile, envelope, userId })).rejects.toThrow()
        const exported = await createVerifiedSshKeyExport({ entry, passphrase, keyFile, envelope, userId })
        expect(exported).toBe(text)
        writeFileSync(source, exported, { mode: 0o600 })
        expect(run(['-y', '-P', keyPassphrase, '-f', source]).split(' ')[1]).toBe(itemFieldValue(entry, 'ssh-public-key').split(' ')[1])
      }
    } finally {
      rmSync(dir, { recursive: true, force: true })
      keyFileSecret.fill(0); derived.key.fill(0); dek.fill(0)
    }
  }, 60_000)
})
