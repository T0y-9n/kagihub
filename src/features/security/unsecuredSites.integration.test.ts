import { expect, it } from 'vitest'
import { existsSync, mkdirSync, readFileSync, rmdirSync, unlinkSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { decryptVaultEnvelope, encryptVaultDocument, generateSpaceDek, type VaultDocument } from '../../core'
import { documentFor, viewEntriesFromDocument } from '../../storage/vaultPersistence'
import type { VaultEntry } from '../vault/types'
import { buildUnsecuredSiteAudit, upgradeEntryToHttps } from './unsecuredSites'

const at = '2026-12-02T07:00:00.000Z'

function login(id: string, url: string, ruleUrls: string[]): VaultEntry {
  return {
    space: 'personal', id, parentId: null, kind: 'login', title: `項目${id}`, description: '', environment: 'local', ownerLabel: '', url,
    urlRules: ruleUrls.map((ruleUrl, index) => ({ id: `rule-${id}-${index}`, url: ruleUrl, mode: 'exact' as const })),
    fields: [{ id: `field-${id}`, label: '秘密', purpose: 'password', value: crypto.randomUUID() + 'Aa!', sensitive: true, autofill: true }],
    tags: [], favorite: false, updatedAt: at,
  }
}

async function encryptAndOpen(entries: VaultEntry[], previous?: VaultDocument): Promise<{ document: VaultDocument; entries: VaultEntry[] }> {
  const document = documentFor('personal', entries, previous?.spaceId ?? crypto.randomUUID(), previous)
  const key = generateSpaceDek()
  const envelope = await encryptVaultDocument(document, key, [], {
    name: 'argon2id', salt: crypto.randomUUID(), userKekSalt: crypto.randomUUID(), memoryKiB: 19 * 1024, iterations: 2, parallelism: 1,
  })
  const folder = join(tmpdir(), `kv-httpaudit-${crypto.randomUUID()}`)
  const file = join(folder, 'vault.json')
  mkdirSync(folder)
  try {
    writeFileSync(file, JSON.stringify(envelope), 'utf8')
    const opened = await decryptVaultEnvelope(JSON.parse(readFileSync(file, 'utf8')) as typeof envelope, key)
    return { document: opened, entries: viewEntriesFromDocument(opened, 'personal') }
  } finally {
    key.fill(0)
    if (existsSync(file)) unlinkSync(file)
    if (existsSync(folder)) rmdirSync(folder)
  }
}

it('saves the https upgrade through a real encrypted vault and keeps the http version in the history', async () => {
  const entry = login('shop', 'http://shop.example.com/login', ['http://shop.example.com/login', 'http://192.168.10.2/'])
  const first = await encryptAndOpen([entry])
  expect(buildUnsecuredSiteAudit(first.entries).map(row => row.urls)).toEqual([['http://shop.example.com/login']])

  const upgraded = upgradeEntryToHttps(first.entries[0]!, false)
  const second = await encryptAndOpen([upgraded], first.document)
  const reopened = second.entries[0]!
  expect(reopened.url).toBe('https://shop.example.com/login')
  expect(reopened.urlRules?.map(rule => rule.url)).toEqual(['https://shop.example.com/login', 'http://192.168.10.2/'])
  expect(buildUnsecuredSiteAudit(second.entries)).toEqual([])

  const versions = (second.document.entryVersions ?? []).filter(version => version.entryId === entry.id)
  expect(versions).toHaveLength(1)
  expect(JSON.stringify(versions[0]!.snapshot)).toContain('http://shop.example.com/login')
})
