import { expect, it } from 'vitest'
import { existsSync, mkdirSync, readFileSync, rmdirSync, unlinkSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { decryptVaultEnvelope, encryptVaultDocument, generateSpaceDek, mergeVaultDocuments, type VaultDocument } from '../../core'
import { documentFor, viewEntriesFromDocument } from '../../storage/vaultPersistence'
import type { VaultEntry } from '../vault/types'
import { buildVaultSafetyScore, updateAuditIgnore } from './securityAudit'

const at = '2026-12-02T07:00:00.000Z'

function login(id: string, secret: string): VaultEntry {
  return {
    space: 'personal', id, parentId: null, kind: 'login', title: `項目${id}`, description: '', environment: 'local', ownerLabel: '',
    url: '', fields: [{ id: `field-${id}`, label: '秘密', purpose: 'password', value: secret, sensitive: true, autofill: true }],
    tags: [], favorite: false, updatedAt: at,
  }
}

async function encryptAndOpen(entries: VaultEntry[], previous?: VaultDocument): Promise<{ document: VaultDocument; entries: VaultEntry[] }> {
  const document = documentFor('personal', entries, previous?.spaceId ?? crypto.randomUUID(), previous)
  const key = generateSpaceDek()
  const envelope = await encryptVaultDocument(document, key, [], {
    name: 'argon2id', salt: crypto.randomUUID(), userKekSalt: crypto.randomUUID(), memoryKiB: 19 * 1024, iterations: 2, parallelism: 1,
  })
  const folder = join(tmpdir(), `kv-watchtower-${crypto.randomUUID()}`)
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

it('stores exclude and restore through a real encrypted vault while changing the score', async () => {
  const healthy = login('safe', crypto.randomUUID() + 'Aa!')
  const troubled = login('weak', crypto.randomUUID().slice(0, 7))
  const issues = [{ space: 'personal' as const, id: troubled.id, kinds: ['weak'] as const }]
  const ignored = updateAuditIgnore(troubled, ['weak'], true, at, false)

  const first = await encryptAndOpen([healthy, ignored])
  expect(first.entries.find(entry => entry.id === troubled.id)?.auditIgnore).toEqual({ kinds: ['weak'], at })
  expect(buildVaultSafetyScore(first.entries, issues).score).toBe(100)

  const reopened = first.entries.find(entry => entry.id === troubled.id)!
  const restored = updateAuditIgnore(reopened, ['weak'], false, at, false)
  const second = await encryptAndOpen(first.entries.map(entry => entry.id === restored.id ? restored : entry), first.document)
  expect(second.entries.find(entry => entry.id === troubled.id)?.auditIgnore).toBeUndefined()
  expect(buildVaultSafetyScore(second.entries, issues).score).toBe(50)
})

it('opens a legacy encrypted vault whose entries have no audit exclusion field', async () => {
  const legacy = await encryptAndOpen([login('legacy', crypto.randomUUID() + 'Aa!')])
  expect(legacy.entries).toHaveLength(1)
  expect(legacy.entries[0]?.auditIgnore).toBeUndefined()
})

it('keeps an exclusion when another device renames the same entry', async () => {
  const base = (await encryptAndOpen([login('merge', crypto.randomUUID() + 'Aa!')])).document
  const local = structuredClone(base)
  local.entries[0] = { ...local.entries[0]!, auditIgnore: { kinds: ['old'], at }, revision: 2 }
  const remote = structuredClone(base)
  remote.entries[0] = { ...remote.entries[0]!, title: '別の端末で変更', revision: 2 }

  const merged = mergeVaultDocuments(base, local, remote)
  expect(merged.hasConflicts).toBe(false)
  expect(merged.document.entries[0]).toMatchObject({ title: '別の端末で変更', auditIgnore: { kinds: ['old'], at } })
})
