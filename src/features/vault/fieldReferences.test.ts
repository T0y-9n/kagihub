import { describe, expect, it } from 'vitest'
import { decryptVaultEnvelope, deriveUserKek, encryptVaultDocument, generateSpaceDek, wrapSpaceKey } from '../../core'
import { randomBytes } from '../../core/encoding'
import { documentFor, viewEntriesFromDocument } from '../../storage/vaultPersistence'
import type { VaultEntry } from './types'
import {
  exportableReferenceEntryKeys,
  fieldReferenceLabel,
  referenceEntryKey,
  referencingEntries,
  resolveEntryReferences,
  resolveFieldReference,
} from './fieldReferences'

const at = '2026-12-02T02:00:00.000Z'

async function throughEncryptedVault(entries: VaultEntry[]): Promise<VaultEntry[]> {
  const document = documentFor('personal', entries, 'field-reference-space')
  const dek = generateSpaceDek()
  const derived = await deriveUserKek(`field-reference-${crypto.randomUUID()}`, randomBytes(32), { memoryKiB: 19 * 1024, iterations: 2 })
  const wrapped = await wrapSpaceKey(dek, derived.key, 'user', 'field-reference-user', document.vaultId)
  const envelope = await encryptVaultDocument(document, dek, [wrapped], derived.kdf)
  const opened = await decryptVaultEnvelope(envelope, dek)
  dek.fill(0)
  derived.key.fill(0)
  return viewEntriesFromDocument(opened, 'personal')
}

describe('KeePass field references in an encrypted vault', () => {
  it('resolves one step and every KeePass selector without exposing values in the reference itself', async () => {
    const targetId = crypto.randomUUID()
    const sourceId = crypto.randomUUID()
    const secret = `secret-${crypto.randomUUID()}`
    const entries = await throughEncryptedVault([
      {
        id: targetId, parentId: null, kind: 'login', title: '参照先', description: '参照先のメモ', environment: 'cloud', ownerLabel: '',
        url: 'https://reference.example.test/path', fields: [
          { id: crypto.randomUUID(), label: 'ログインID', purpose: 'username', value: 'reference-user', sensitive: false, autofill: true },
          { id: crypto.randomUUID(), label: 'パスワード', purpose: 'password', value: secret, sensitive: true, autofill: true },
        ], tags: [], favorite: false, createdAt: at, updatedAt: at, space: 'personal',
      },
      {
        id: sourceId, parentId: null, kind: 'login', title: '参照元', description: '', environment: 'cloud', ownerLabel: '', url: '', fields: [
          { id: crypto.randomUUID(), label: 'ログインID', purpose: 'username', value: `{REF:U@I:${targetId}}`, sensitive: false, autofill: true },
          { id: crypto.randomUUID(), label: 'パスワード', purpose: 'password', value: `{REF:P@I:${targetId}}`, sensitive: true, autofill: true },
        ], tags: [], favorite: false, createdAt: at, updatedAt: at, space: 'personal',
      },
    ])
    const source = entries.find((entry) => entry.id === sourceId)!

    expect(resolveEntryReferences(source, entries).fields.map((field) => field.value)).toEqual(['reference-user', secret])
    expect(resolveFieldReference(`{REF:A@I:${targetId}}`, entries, { source })).toBe('https://reference.example.test/path')
    expect(resolveFieldReference(`{REF:N@I:${targetId}}`, entries, { source })).toBe('参照先のメモ')
    expect(resolveFieldReference(`{REF:T@I:${targetId}}`, entries, { source })).toBe('参照先')
    expect(fieldReferenceLabel(`{REF:P@I:${targetId}}`, entries, source)).toEqual({ targetId, label: '〈参照先〉のパスワードを使用' })
    expect(JSON.stringify(source)).not.toContain(secret)
  }, 30_000)

  it('resolves five nested references and stops a sixth level', async () => {
    const ids = Array.from({ length: 7 }, () => crypto.randomUUID())
    const finalValue = `nested-${crypto.randomUUID()}`
    const entries = await throughEncryptedVault(ids.map((id, index) => ({
      id, parentId: null, kind: 'login' as const, title: `段${index + 1}`, description: '', environment: 'other' as const, ownerLabel: '', url: '',
      fields: [{ id: crypto.randomUUID(), label: 'パスワード', purpose: 'password' as const,
        value: index === ids.length - 1 ? finalValue : `{REF:P@I:${ids[index + 1]}}`, sensitive: true, autofill: true }],
      tags: [], favorite: false, createdAt: at, updatedAt: at, space: 'personal' as const,
    })))

    expect(resolveFieldReference(`{REF:P@I:${ids[2]}}`, entries, { source: entries[0] })).toBe(finalValue)
    expect(() => resolveFieldReference(`{REF:P@I:${ids[1]}}`, entries, { source: entries[0] })).toThrow('参照の入れ子は5段までです')
  }, 30_000)

  it('detects a cycle and a missing target with the specified messages', async () => {
    const firstId = crypto.randomUUID()
    const secondId = crypto.randomUUID()
    const entries = await throughEncryptedVault([
      {
        id: firstId, parentId: null, kind: 'login', title: '輪A', description: '', environment: 'other', ownerLabel: '', url: '',
        fields: [{ id: crypto.randomUUID(), label: 'パスワード', purpose: 'password', value: `{REF:P@I:${secondId}}`, sensitive: true, autofill: true }],
        tags: [], favorite: false, createdAt: at, updatedAt: at, space: 'personal',
      },
      {
        id: secondId, parentId: null, kind: 'login', title: '輪B', description: '', environment: 'other', ownerLabel: '', url: '',
        fields: [{ id: crypto.randomUUID(), label: 'パスワード', purpose: 'password', value: `{REF:P@I:${firstId}}`, sensitive: true, autofill: true }],
        tags: [], favorite: false, createdAt: at, updatedAt: at, space: 'personal',
      },
    ])

    expect(() => resolveFieldReference(`{REF:P@I:${firstId}}`, entries, { source: entries[0] })).toThrow('参照が輪になっています')
    expect(() => resolveFieldReference(`{REF:P@I:${crypto.randomUUID()}}`, entries, { source: entries[0] })).toThrow('参照先の項目がありません')
  }, 30_000)

  it('refuses a target that cannot be exported and counts incoming references for destructive actions', async () => {
    const targetId = crypto.randomUUID()
    const sourceId = crypto.randomUUID()
    const entries = await throughEncryptedVault([
      {
        id: targetId, parentId: null, kind: 'login', title: '利用専用', description: '', environment: 'other', ownerLabel: '', url: '',
        fields: [{ id: crypto.randomUUID(), label: 'パスワード', purpose: 'password', value: crypto.randomUUID(), sensitive: true, autofill: true }],
        tags: [], favorite: false, createdAt: at, updatedAt: at, space: 'personal',
      },
      {
        id: sourceId, parentId: null, kind: 'login', title: '参照元', description: '', environment: 'other', ownerLabel: '', url: '',
        fields: [{ id: crypto.randomUUID(), label: 'パスワード', purpose: 'password', value: `{REF:P@I:${targetId}}`, sensitive: true, autofill: true }],
        tags: [], favorite: false, createdAt: at, updatedAt: at, space: 'personal',
      },
    ])
    const source = entries.find((entry) => entry.id === sourceId)!

    expect(() => resolveEntryReferences(source, entries, { canUse: (entry) => entry.id !== targetId })).toThrow('参照先の項目は表示・コピーできません')
    expect(referencingEntries(entries, targetId).map((entry) => entry.id)).toEqual([sourceId])
  }, 30_000)

  it('derives use-only denial from the encrypted vault sharing settings', async () => {
    const memberId = crypto.randomUUID()
    const targetId = crypto.randomUUID()
    const sourceId = crypto.randomUUID()
    const target: VaultEntry = {
      id: targetId, parentId: null, kind: 'login', title: '利用専用の参照先', description: '', environment: 'other', ownerLabel: '', url: '',
      fields: [{ id: crypto.randomUUID(), label: 'パスワード', purpose: 'password', value: crypto.randomUUID(), sensitive: true, autofill: true }],
      tags: [], favorite: false, createdAt: at, updatedAt: at, space: 'shared',
    }
    const source: VaultEntry = {
      id: sourceId, parentId: null, kind: 'login', title: '参照元', description: '', environment: 'other', ownerLabel: '', url: '',
      fields: [{ id: crypto.randomUUID(), label: 'パスワード', purpose: 'password', value: `{REF:P@I:${targetId}}`, sensitive: true, autofill: true }],
      tags: [], favorite: false, createdAt: at, updatedAt: at, space: 'shared',
    }
    const document = documentFor('shared', [target, source], 'field-reference-use-only')
    document.settings.itemShares = [{
      id: crypto.randomUUID(), entryId: targetId, memberId, memberLabel: '利用者', createdAt: at,
      createdByDeviceId: crypto.randomUUID(), revokedAt: null, rotatedAt: null, accessMode: 'use_only',
    }]
    const dek = generateSpaceDek()
    const derived = await deriveUserKek(`use-only-${crypto.randomUUID()}`, randomBytes(32), { memoryKiB: 19 * 1024, iterations: 2 })
    const wrapped = await wrapSpaceKey(dek, derived.key, 'user', memberId, document.vaultId)
    const opened = await decryptVaultEnvelope(await encryptVaultDocument(document, dek, [wrapped], derived.kdf), dek)
    const entries = viewEntriesFromDocument(opened, 'shared')
    const usable = exportableReferenceEntryKeys(entries, { shared: opened }, memberId)
    const openedSource = entries.find((entry) => entry.id === sourceId)!

    expect(usable.has(referenceEntryKey(openedSource))).toBe(true)
    expect(usable.has(referenceEntryKey(entries.find((entry) => entry.id === targetId)!))).toBe(false)
    expect(() => resolveEntryReferences(openedSource, entries, { canUse: (entry) => usable.has(referenceEntryKey(entry)) }))
      .toThrow('参照先の項目は表示・コピーできません')
    dek.fill(0)
    derived.key.fill(0)
  }, 30_000)
})
