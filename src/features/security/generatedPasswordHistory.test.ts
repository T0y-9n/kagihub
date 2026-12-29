import { describe, expect, it } from 'vitest'
import { decryptVaultEnvelope, encryptVaultDocument, type VaultDocument } from '../../core'
import {
  appendGeneratedPasswordHistory,
  generatedPasswordHistoryFromSettings,
  generatedPasswordHistorySettings,
} from './generatedPasswordHistory'

const NOW = new Date('2026-12-02T03:00:00.000Z')

function historyItem(index: number, generatedAt: string) {
  return { id: `generated-${index}`, value: `Alpha!${index}`, generatedAt, entryTitle: `項目${index}`, entryUrl: `https://site-${index}.example.test` }
}

describe('generated password history retention', () => {
  it('keeps the newest fifty records', () => {
    const records = Array.from({ length: 51 }, (_, index) => historyItem(index, new Date(NOW.getTime() - index * 60_000).toISOString()))

    const kept = generatedPasswordHistoryFromSettings(generatedPasswordHistorySettings(records), NOW)

    expect(kept).toHaveLength(50)
    expect(kept[0]?.id).toBe('generated-0')
    expect(kept.at(-1)?.id).toBe('generated-49')
  })

  it('keeps a record at thirty days and removes one older than thirty days', () => {
    const atLimit = historyItem(1, new Date(NOW.getTime() - 30 * 24 * 60 * 60 * 1_000).toISOString())
    const tooOld = historyItem(2, new Date(NOW.getTime() - (30 * 24 * 60 * 60 * 1_000 + 1)).toISOString())

    const kept = generatedPasswordHistoryFromSettings(generatedPasswordHistorySettings([tooOld, atLimit]), NOW)

    expect(kept.map((item) => item.id)).toEqual([atLimit.id])
  })

  it('puts a newly used value first and applies retention in the same operation', () => {
    const prior = Array.from({ length: 50 }, (_, index) => historyItem(index, new Date(NOW.getTime() - (index + 1) * 60_000).toISOString()))
    const newest = historyItem(99, NOW.toISOString())

    const kept = appendGeneratedPasswordHistory(generatedPasswordHistorySettings(prior), newest, NOW)

    expect(kept).toHaveLength(50)
    expect(kept[0]).toEqual(newest)
    expect(kept.some((item) => item.id === 'generated-49')).toBe(false)
  })
})

it('round-trips history through the encrypted personal document without writing it to localStorage', async () => {
  const value = 'Alpha!7-short'
  const item = { id: 'generated-a', value, generatedAt: NOW.toISOString(), entryTitle: '管理画面', entryUrl: 'https://vault.example.test' }
  const document: VaultDocument = {
    schemaVersion: 1, vaultId: 'personal-vault', spaceId: 'personal-space', name: '個人保管庫',
    createdAt: NOW.toISOString(), updatedAt: NOW.toISOString(), entries: [], tombstones: [], changes: [],
    settings: generatedPasswordHistorySettings([item]),
  }
  if (typeof localStorage !== 'undefined') localStorage.setItem('unrelated-check', 'kept')
  const storageBefore = typeof localStorage === 'undefined'
    ? null
    : Array.from({ length: localStorage.length }, (_, index) => [localStorage.key(index), localStorage.getItem(localStorage.key(index) ?? '')])
  const dek = crypto.getRandomValues(new Uint8Array(32))
  const envelope = await encryptVaultDocument(document, dek, [], {
    name: 'argon2id', salt: 'history-salt', userKekSalt: 'history-user-salt', memoryKiB: 65_536, iterations: 3, parallelism: 1,
  })

  const restored = await decryptVaultEnvelope(envelope, dek)

  expect(generatedPasswordHistoryFromSettings(restored.settings, NOW)).toEqual([item])
  expect(JSON.stringify(envelope)).not.toContain(value)
  if (storageBefore === null) expect('localStorage' in globalThis).toBe(false)
  else {
    const storageAfter = Array.from({ length: localStorage.length }, (_, index) => [localStorage.key(index), localStorage.getItem(localStorage.key(index) ?? '')])
    expect(storageAfter).toEqual(storageBefore)
    expect(JSON.stringify(storageAfter)).not.toContain(value)
    localStorage.removeItem('unrelated-check')
  }
})
