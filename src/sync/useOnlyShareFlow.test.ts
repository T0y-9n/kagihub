import { describe, expect, it } from 'vitest'
import { generateFillKeyPair, openUseOnlyCapsule, type UseOnlyCapsuleFields } from '../../broker/src/fill-crypto'
import { collectUseOnlyDrafts } from '../components/UseOnlyShareDialog'
import { encryptVaultDocument, generateSpaceDek } from '../core/crypto'
import { toBase64Url } from '../core/encoding'
import { createUseOnlyShare, ledgerFromCreated, toUseOnlyLedgerSettings } from '../core/useOnlySharing'
import type { VaultEntry } from '../features/vault/types'
import type { VaultSession } from '../storage/vaultPersistence'
import { followAndPersistLiveUseOnlyShares } from './useOnlyProjection'
import { prepareUseOnlyPublication, resealUseOnlyShare, retryUseOnlyShare, shareUseOnly, useOnlyRecipients, UseOnlyNoFillKeyError } from './useOnlyShareFlow'

const owner = '11111111-1111-4111-8111-111111111111'
const staff = '22222222-2222-4222-8222-222222222222'

function login(title: string, url: string, password: string): VaultEntry {
  return { id: crypto.randomUUID(), kind: 'login', parentId: null, title, url, description: '', ownerLabel: '',
    environment: 'local', space: 'shared', tags: [], favorite: false, updatedAt: new Date().toISOString(),
    fields: [
      { id: 'u', label: 'ID', purpose: 'username', value: `user-${title}`, sensitive: false, autofill: true },
      { id: 'p', label: 'パスワード', purpose: 'password', value: password, sensitive: true, autofill: true },
    ] }
}

function card(title: string): VaultEntry {
  return { id: crypto.randomUUID(), kind: 'card', parentId: null, title, url: '', description: '', ownerLabel: '',
    environment: 'local', space: 'personal', tags: [], favorite: false, updatedAt: new Date().toISOString(),
    fields: [
      { id: 'h', label: '名義', purpose: 'card-holder', value: 'TARO YAMADA', sensitive: false, autofill: true },
      { id: 'n', label: 'カード番号', purpose: 'card-number', value: `4${'1'.repeat(15)}`, sensitive: true, autofill: true },
      { id: 'e', label: '有効期限', purpose: 'card-expiry', value: '03/2099', sensitive: false, autofill: true },
      { id: 'c', label: 'セキュリティコード', purpose: 'card-cvc', value: '123', sensitive: true, autofill: true },
    ] }
}

describe('自動入力専用で共有する', () => {
  it('受け手の端末ごとに封をし、相手の端末の鍵でだけ開ける。目録と台帳には値を入れない', async () => {
    const password = crypto.randomUUID()
    const entry = login('勤怠', 'https://kintai.example.test/login', password)
    const device = generateFillKeyPair('44444444-4444-4444-8444-444444444444')
    const keys = [{ device_id: '33333333-3333-4333-8333-333333333333', device_fill_key_id: '44444444-4444-4444-8444-444444444444',
      key_generation: 1, public_key_base64url: toBase64Url(new Uint8Array(device.publicKeyUncompressed)) }]
    const drafts = collectUseOnlyDrafts([entry], 'entry', entry.id)
    const { record, capsules } = await prepareUseOnlyPublication({ ownerUserId: owner, entries: [entry], keys,
      request: { recipientUserId: staff, scopeKind: 'entry', scopeRootId: entry.id, drafts }, now: '2026-11-27T15:00:00.000Z' })

    expect(record.publishState).toBe('pending')
    expect(record.share).toMatchObject({ owner_user_id: owner, recipient_user_id: staff, access_mode: 'use_only', revision: 1 })
    expect(record.catalog.map(row => row.allowed_origins)).toEqual([['https://kintai.example.test']])
    expect(JSON.stringify(record)).not.toContain(password)
    expect(capsules).toHaveLength(1)
    expect(JSON.stringify(capsules)).not.toContain(password)
    const opened = openUseOnlyCapsule(capsules[0] as unknown as UseOnlyCapsuleFields, device.privateKey, ['https://kintai.example.test'])
    expect(opened.fields).toContainEqual({ purpose: 'password', value: password })
  })

  it('受け手の端末が自動入力の鍵をまだ登録していなければ、共有を作らずに理由を返す', async () => {
    const entry = login('勤怠', 'https://kintai.example.test/login', crypto.randomUUID())
    await expect(prepareUseOnlyPublication({ ownerUserId: owner, entries: [entry], keys: [],
      request: { recipientUserId: staff, scopeKind: 'entry', scopeRootId: entry.id, drafts: collectUseOnlyDrafts([entry], 'entry', entry.id) } }))
      .rejects.toBeInstanceOf(UseOnlyNoFillKeyError)
  })

  it('照合済み端末がない間、共有・再送・投影の全経路を登録待ちにする', async () => {
    const entry = login('勤怠', 'https://kintai.example.test/login', crypto.randomUUID())
    const drafts = collectUseOnlyDrafts([entry], 'entry', entry.id)
    const request = { recipientUserId: staff, scopeKind: 'entry' as const, scopeRootId: entry.id, drafts }
    const now = new Date().toISOString()
    const created = createUseOnlyShare({ owner_user_id: owner, recipient_user_id: staff, scope_kind: 'entry',
      scope_root_id: entry.id, created_at: now, entries: drafts, keys: [] })
    const record = { ...ledgerFromCreated(created, now), publishState: 'published' as const }
    const dek = generateSpaceDek()
    const spaceId = crypto.randomUUID()
    const settings = toUseOnlyLedgerSettings([record])
    const envelope = await encryptVaultDocument({ schemaVersion: 1, vaultId: crypto.randomUUID(), spaceId,
      name: '試験', createdAt: now, updatedAt: now, entries: [], tombstones: [], changes: [], settings }, dek, [],
    { name: 'argon2id', salt: 'salt', userKekSalt: 'user-salt', memoryKiB: 8, iterations: 1, parallelism: 1 })
    const space = { dek, envelope, revision: 1 }
    const session: VaultSession = { shared: space, personal: space, identity: { organizationId: crypto.randomUUID(),
      userId: owner, ownerUserId: owner, role: 'owner', spaceIds: { shared: spaceId, personal: spaceId } } }
    const input = { session, entries: [entry] }

    await expect(shareUseOnly({ ...input, request })).rejects.toThrow('登録待ち')
    await expect(retryUseOnlyShare({ ...input, record })).rejects.toThrow('登録待ち')
    await expect(resealUseOnlyShare({ ...input, record })).rejects.toThrow('登録待ち')
    await expect(followAndPersistLiveUseOnlyShares({ ...input, ledger: [record] }))
      .resolves.toMatchObject({ records: [record], added: 0, skippedNoFillKey: 1 })
  })

  it('個別カードは人が許可したHTTPS originだけを目録へ残し、カード欄を端末鍵へ封じる', async () => {
    const entry = card('支払い用')
    const allowedOrigin = 'https://payment.example.test'
    const fillKeyId = crypto.randomUUID()
    const device = generateFillKeyPair(fillKeyId)
    const keys = [{ device_id: crypto.randomUUID(), device_fill_key_id: fillKeyId,
      key_generation: 1, public_key_base64url: toBase64Url(new Uint8Array(device.publicKeyUncompressed)) }]
    const drafts = collectUseOnlyDrafts([entry], 'entry', entry.id, { [entry.id]: allowedOrigin })
    const { record, capsules } = await prepareUseOnlyPublication({ ownerUserId: owner, entries: [entry], keys,
      request: { recipientUserId: staff, scopeKind: 'entry', scopeRootId: entry.id, drafts } })

    expect(record.catalog[0]?.allowed_origins).toEqual([allowedOrigin])
    const opened = openUseOnlyCapsule(capsules[0] as unknown as UseOnlyCapsuleFields, device.privateKey, [allowedOrigin])
    expect(opened.fields).toContainEqual({ purpose: 'card-number', label: 'カード番号', value: `4${'1'.repeat(15)}` })
    expect(opened.fields).toContainEqual({ purpose: 'card-cvc', label: 'セキュリティコード', value: '123' })
  })

  it('共有の相手には、利用中のスタッフだけを出し、自分と停止中・招待中の人は出さない', () => {
    const at = '2026-11-01T00:00:00.000Z'
    expect(useOnlyRecipients([
      { id: owner, displayName: 'Owner', email: 'o@example.test', role: 'owner', status: 'active', createdAt: at },
      { id: staff, displayName: '職員A', email: 'a@example.test', role: 'member', status: 'active', createdAt: at },
      { id: '55555555-5555-4555-8555-555555555555', displayName: '職員B', email: 'b@example.test', role: 'member', status: 'suspended', createdAt: at },
      { id: '66666666-6666-4666-8666-666666666666', displayName: '職員C', email: 'c@example.test', role: 'manager', status: 'invited', createdAt: at },
    ], owner)).toEqual([{ id: staff, label: '職員A' }])
  })
})
