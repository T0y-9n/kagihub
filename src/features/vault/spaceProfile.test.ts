import { DOMParser, XMLSerializer } from '@xmldom/xmldom'
import { mkdtemp, readFile, rmdir, unlink, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { Credentials, Kdbx, ProtectedValue } from 'kdbxweb'
import { describe, expect, it } from 'vitest'
import { encryptVaultDocument, mergeSettings, type VaultDocument } from '../../core'
import { exportVaultKdbx } from '../export/vaultExport'
import { parseKeePassXml } from '../import/keepass'
import { parseKeePassKdbx } from '../import/keepass-kdbx'
import { documentFor, readLocalSpaceProfile, viewEntriesFromDocument, type VaultSession } from '../../storage/vaultPersistence'
import {
  EMPTY_SPACE_PROFILE, SPACE_DESCRIPTION_MAX_CHARS, kdbxMetaForSpaces, readSpaceProfile, spaceProfileFromImport, spaceProfileSettings,
} from './spaceProfile'
import type { VaultEntry } from './types'

if (!globalThis.DOMParser) Object.assign(globalThis, { DOMParser, XMLSerializer })

async function throughRealFile(name: string, value: ArrayBuffer): Promise<ArrayBuffer> {
  const directory = await mkdtemp(join(tmpdir(), 'key-vault-space-profile-'))
  const path = join(directory, name)
  try {
    await writeFile(path, new Uint8Array(value))
    const bytes = await readFile(path)
    return Uint8Array.from(bytes).buffer
  } finally {
    await unlink(path).catch(() => undefined)
    await rmdir(directory).catch(() => undefined)
  }
}

function login(title: string): VaultEntry {
  return {
    id: crypto.randomUUID(), parentId: null, kind: 'login', title, description: '', environment: 'cloud', ownerLabel: '',
    url: 'https://portal.example/login', fields: [], tags: [], favorite: false, updatedAt: '', space: 'personal',
  }
}

describe('space profile settings', () => {
  it('reads an absent or malformed profile as empty', () => {
    expect(readSpaceProfile(undefined)).toEqual(EMPTY_SPACE_PROFILE)
    expect(readSpaceProfile({ defaultUserName: 42, spaceDescription: ['x'] })).toEqual(EMPTY_SPACE_PROFILE)
  })

  it('writes trimmed values and reads them back', () => {
    const settings = spaceProfileSettings({ defaultUserName: '  staff-a  ', description: '  事業所の共有  ' })
    expect(readSpaceProfile(settings)).toEqual({ defaultUserName: 'staff-a', description: '事業所の共有' })
  })

  it('refuses a description longer than the limit, counted in characters', () => {
    const atLimit = '介'.repeat(SPACE_DESCRIPTION_MAX_CHARS)
    expect(readSpaceProfile(spaceProfileSettings({ defaultUserName: '', description: atLimit })).description).toBe(atLimit)
    expect(() => spaceProfileSettings({ defaultUserName: '', description: `${atLimit}介` })).toThrow()
  })

  it('refuses a default user name with a line break', () => {
    expect(() => spaceProfileSettings({ defaultUserName: 'a\nb', description: '' })).toThrow()
  })

  it('fills only empty fields from an imported database', () => {
    const current = { defaultUserName: 'kept-user', description: '' }
    expect(spaceProfileFromImport(current, { defaultUserName: 'file-user', description: 'from file' }))
      .toEqual({ defaultUserName: 'kept-user', description: 'from file' })
  })

  it('cuts an imported description to the limit instead of refusing the import', () => {
    const long = 'x'.repeat(SPACE_DESCRIPTION_MAX_CHARS + 30)
    expect(spaceProfileFromImport(EMPTY_SPACE_PROFILE, { description: long }).description).toHaveLength(SPACE_DESCRIPTION_MAX_CHARS)
  })

  it('puts a value in the KeePass meta only when every exported space agrees on it', () => {
    const profiles = {
      shared: { defaultUserName: 'same', description: 'shared text' },
      personal: { defaultUserName: 'same', description: 'personal text' },
    }
    expect(kdbxMetaForSpaces(profiles, ['shared', 'personal'])).toEqual({ defaultUserName: 'same', description: '' })
    expect(kdbxMetaForSpaces(profiles, ['personal'])).toEqual({ defaultUserName: 'same', description: 'personal text' })
  })

  it('keeps the local profile when two devices changed it (the existing settings rule: local wins)', () => {
    const local = spaceProfileSettings({ defaultUserName: 'local', description: 'local text' })
    const remote = spaceProfileSettings({ defaultUserName: 'remote', description: 'remote text' })
    expect(readSpaceProfile(mergeSettings(local, remote))).toEqual({ defaultUserName: 'local', description: 'local text' })
  })

  it('keeps the profile when an item is saved without passing it', () => {
    const previous = documentFor('personal', [], 'space-personal', undefined, spaceProfileSettings({ defaultUserName: 'staff', description: 'note' }))
    const next = documentFor('personal', [...viewEntriesFromDocument(previous, 'personal'), login('New')], previous.spaceId, previous)
    expect(readSpaceProfile(next.settings)).toEqual({ defaultUserName: 'staff', description: 'note' })
  })

  it('reads the profile only from the selected encrypted space', async () => {
    const shared: VaultDocument = documentFor('shared', [], 'space-shared', undefined, spaceProfileSettings({ defaultUserName: 'office', description: '事業所' }))
    const personal: VaultDocument = documentFor('personal', [], 'space-personal')
    const dek = crypto.getRandomValues(new Uint8Array(32))
    const kdf = { name: 'argon2id' as const, salt: 'fixture-salt', userKekSalt: 'fixture-user-kek-salt', memoryKiB: 65_536, iterations: 3, parallelism: 1 }
    const session = {
      identity: { organizationId: 'org', userId: 'member', ownerUserId: 'owner', role: 'member' as const,
        spaceIds: { shared: shared.spaceId, personal: personal.spaceId } },
      shared: { dek, envelope: await encryptVaultDocument(shared, dek, [], kdf), revision: 1 },
      personal: { dek, envelope: await encryptVaultDocument(personal, dek, [], kdf), revision: 1 },
    } as VaultSession

    await expect(readLocalSpaceProfile('shared', session)).resolves.toEqual({ defaultUserName: 'office', description: '事業所' })
    await expect(readLocalSpaceProfile('personal', session)).resolves.toEqual(EMPTY_SPACE_PROFILE)
  })
})

describe('space profile through KeePass files', () => {
  it('writes DefaultUserName and DatabaseDescription into a real KDBX file and reads them back', async () => {
    const exportPassphrase = `keepass-${crypto.randomUUID()}`
    const meta = { defaultUserName: 'staff-a', description: '事業所の共有の金庫' }
    const data = await throughRealFile('space-profile.kdbx', await exportVaultKdbx([login('Portal')], ['personal'], exportPassphrase, [], undefined, undefined, meta))

    const credentials = new Credentials(ProtectedValue.fromString(exportPassphrase))
    await credentials.ready
    const database = await Kdbx.load(data, credentials)
    expect(database.meta.defaultUser).toBe('staff-a')
    expect(database.meta.desc).toBe('事業所の共有の金庫')
    await credentials.setPassword(null)

    const parsed = await parseKeePassKdbx(data, exportPassphrase)
    expect(parsed.defaultUserName).toBe('staff-a')
    expect(parsed.description).toBe('事業所の共有の金庫')
  })

  it('reads DefaultUserName and DatabaseDescription from KeePass XML', () => {
    const parsed = parseKeePassXml(`<?xml version="1.0" encoding="utf-8"?><KeePassFile><Meta><DatabaseName>DB</DatabaseName>
      <DatabaseDescription>office vault</DatabaseDescription><DefaultUserName>xml-user</DefaultUserName></Meta>
      <Root><Group><UUID>AAAAAAAAAAAAAAAAAAAAAA==</UUID><Name>Root</Name></Group></Root></KeePassFile>`)
    expect(parsed.defaultUserName).toBe('xml-user')
    expect(parsed.description).toBe('office vault')
  })
})
