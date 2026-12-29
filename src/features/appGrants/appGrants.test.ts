import { createHash, generateKeyPairSync, randomBytes, randomUUID } from 'node:crypto'
import { describe, expect, it } from 'vitest'
import { decryptVaultEnvelope, encryptVaultDocument } from '../../core/crypto'
import { mergeSettings } from '../../core/merge'
import {
  appAccessSettings, applyExtensionRecords, EMPTY_APP_ACCESS, GRANT_IDLE_MS, grantsForExtension, MAX_DELIVERY_LOG, MAX_GRANTS, MAX_STORED_DELIVERY_LOG,
  readAppAccess, revokeAppGrant, splitAppAccessBySpace,
  type AppDeliveryLog, type AppGrantProposal,
} from './appGrants'
import type { VaultEntry } from '../vault/types'
import { applySavedAppAccess } from './appAccessSave'
import { installHostFingerprint, installHostPinHeads } from './installHostPins'

it('preserves personal SSH host pins through encryption and sync without restoring retired keys', async () => {
  const destination = 'deploy@host.example:/srv/private/token'
  const pin = (replaces: string[]) => {
    const key = generateKeyPairSync('ed25519').publicKey.export({ format: 'jwk' })
    const wire = Buffer.concat([Buffer.from([0, 0, 0, 11]), Buffer.from('ssh-ed25519'),
      Buffer.from([0, 0, 0, 32]), Buffer.from(key.x!, 'base64url')])
    return { id: randomUUID(), destination, publicKey: `ssh-ed25519 ${wire.toString('base64')}`, replaces }
  }
  const original = pin([])
  const replaced = pin([original.id])
  const concurrent = pin([original.id])
  const oldWire = Buffer.from(original.publicKey.split(' ')[1]!, 'base64')
  const expectedFingerprint = createHash('sha256').update(oldWire).digest('base64').replace(/=+$/u, '')
  await expect(installHostFingerprint(original.publicKey)).resolves.toBe(`SHA256:${expectedFingerprint}`)
  const { shared, personal } = splitAppAccessBySpace([], { ...EMPTY_APP_ACCESS, installHostPins: [original, replaced] })
  expect(shared.installHostPins).toBeUndefined()
  const local = appAccessSettings(personal)
  expect(readAppAccess(local, 'shared').installHostPins).toBeUndefined()
  const prior = appAccessSettings({ ...EMPTY_APP_ACCESS, installHostPins: [original] })
  expect(installHostPinHeads(readAppAccess(mergeSettings(prior, local)).installHostPins!, destination)).toEqual([replaced])
  const remote = appAccessSettings({ ...EMPTY_APP_ACCESS, installHostPins: [original, concurrent] })
  const settings = mergeSettings(local, remote)
  const dek = new Uint8Array(randomBytes(32))
  const now = new Date().toISOString()
  const salt = randomBytes(16).toString('base64url')
  const encrypted = await encryptVaultDocument({
    schemaVersion: 1, vaultId: 'host-pin-test', spaceId: 'personal', name: 'Test',
    createdAt: now, updatedAt: now, entries: [], changes: [], tombstones: [], settings,
  }, dek, [], { name: 'argon2id', salt, userKekSalt: salt, memoryKiB: 19 * 1024, iterations: 2, parallelism: 1 })
  expect(JSON.stringify(encrypted)).not.toContain(replaced.publicKey)
  const decoded = await decryptVaultEnvelope(encrypted, dek)
  expect(installHostPinHeads(readAppAccess(decoded.settings).installHostPins!, destination))
    .toEqual(expect.arrayContaining([replaced, concurrent]))
})

const SECRET = 'not-a-real-password'
const SHA = 'a'.repeat(64)
const OTHER_SHA = 'b'.repeat(64)

function entry(id: string, space: VaultEntry['space'] = 'shared'): VaultEntry {
  return {
    id, parentId: null, kind: 'login', title: 'FAX', description: '', environment: 'cloud', ownerLabel: '',
    url: 'https://mail.example.test/webmail',
    fields: [{ id: `${id}-password`, label: 'パスワード', purpose: 'password', value: SECRET, sensitive: true, autofill: true }],
    tags: [], favorite: false, updatedAt: '2026-08-30T00:00:00.000Z', space,
  }
}

function proposal(overrides: Partial<AppGrantProposal> = {}): AppGrantProposal {
  return {
    proposalId: '11111111-1111-4111-8111-111111111111', appId: 'fax-desktop', appLabel: 'FAX-Desktop',
    entryId: 'entry-fax', purpose: 'mail_account', binaryPath: 'C:/Apps/fax-desktop.exe', binarySha256: SHA,
    createdAt: '2026-08-30T01:00:00.000Z', ...overrides,
  }
}

function log(overrides: Partial<AppDeliveryLog> = {}): AppDeliveryLog {
  return {
    id: '22222222-2222-4222-8222-222222222222', at: '2026-08-30T02:00:00.000Z', deviceId: '',
    appId: 'fax-desktop', appLabel: 'FAX-Desktop', entryId: 'entry-fax', entryPath: '共有 / 業務 / FAX',
    auto: true, result: 'DELIVERED', ...overrides,
  }
}

const options = { entries: [entry('entry-fax')], deviceId: 'pwa-local', now: '2026-08-30T03:00:00.000Z' }
let counter = 0
const newId = () => `33333333-3333-4333-8333-${String(counter += 1).padStart(12, '0')}`

describe('app grants (§25.10)', () => {
  it('publishes a saved revocation when an item changed while it was being saved', async () => {
    const { state } = applyExtensionRecords(EMPTY_APP_ACCESS, { proposals: [proposal()], logs: [] }, { ...options, newId })
    const revoked = revokeAppGrant(state, state.grants[0]!.id, options.now)
    const session = { revision: 1 }
    const saved = { revision: 2 }
    let visible = state
    let activeSession = session
    let currentEntries = options.entries
    const saving = Promise.resolve().then(() => saved)
    currentEntries = [...currentEntries, entry('another-entry')]
    const result = await saving.then(next => applySavedAppAccess(
      session, activeSession, next, revoked, (committed, access) => { activeSession = committed; visible = access },
    ))
    expect(activeSession).toBe(saved)
    expect(visible).toBe(revoked)
    expect(currentEntries).toHaveLength(2)
    expect(grantsForExtension(result, Date.parse(options.now))).toEqual([])
  })
  it('turns one ticked popup approval into exactly one grant', () => {
    const result = applyExtensionRecords(EMPTY_APP_ACCESS, { proposals: [proposal()], logs: [] }, { ...options, newId })
    expect(result.created).toHaveLength(1)
    expect(result.state.grants[0]).toMatchObject({ appId: 'fax-desktop', entryId: 'entry-fax', purpose: 'mail_account', binarySha256: SHA, revokedAt: null })
    expect(result.state.grants[0]?.createdByDeviceId).toBe('pwa-local')
  })

  it('rejects a proposal that points at an entry this vault does not have', () => {
    const result = applyExtensionRecords(EMPTY_APP_ACCESS, { proposals: [proposal({ entryId: 'gone' })], logs: [] }, { ...options, newId })
    expect(result.created).toEqual([])
    expect(result.rejected).toHaveLength(1)
  })

  it('replaces an old approval without a space only after the selected item is approved again', () => {
    const first = applyExtensionRecords(EMPTY_APP_ACCESS, { proposals: [proposal()], logs: [] }, { ...options, newId })
    const second = applyExtensionRecords(first.state, {
      proposals: [proposal({ entrySpace: 'shared', createdAt: options.now })], logs: [],
    }, { ...options, newId })
    expect(second.state.grants).toEqual([expect.objectContaining({
      id: first.created[0]!.id, entrySpace: 'shared', createdAt: options.now, revokedAt: null,
    })])
  })

  it('stores and revokes the selected space independently when two items share an ID', () => {
    const entries = [entry('entry-fax', 'personal'), entry('entry-fax', 'shared')]
    const { state } = applyExtensionRecords(EMPTY_APP_ACCESS, {
      proposals: [proposal({ entrySpace: 'personal' }), proposal({ entrySpace: 'shared' })],
      logs: [log({ entrySpace: 'personal' })],
    }, { ...options, entries, newId })
    const spaces = splitAppAccessBySpace(entries, state)
    expect(spaces.personal.grants[0]).toMatchObject({ entrySpace: 'personal', lastUsedAt: log().at })
    expect(spaces.shared.grants[0]).toMatchObject({ entrySpace: 'shared', lastUsedAt: null })
    const restored = readAppAccess(appAccessSettings(state))
    const revoked = revokeAppGrant(restored, spaces.personal.grants[0]!.id, options.now)
    expect(grantsForExtension(revoked, Date.parse(options.now)).map(grant => grant.entrySpace)).toEqual(['shared'])
  })

  it('§25.10.8: a second approval for a rebuilt app updates the recorded executable instead of adding a grant', () => {
    const first = applyExtensionRecords(EMPTY_APP_ACCESS, { proposals: [proposal()], logs: [] }, { ...options, newId })
    const second = applyExtensionRecords(first.state, {
      proposals: [proposal({ proposalId: '44444444-4444-4444-8444-444444444444', binarySha256: OTHER_SHA, binaryPath: 'C:/Apps/fax-desktop.exe' })], logs: [],
    }, { ...options, newId })
    expect(second.state.grants).toHaveLength(1)
    expect(second.updated).toHaveLength(1)
    expect(second.state.grants[0]?.binarySha256).toBe(OTHER_SHA)
    expect(second.state.grants[0]?.identityUpdatedAt).toBe(options.now)
  })

  it('an automatic delivery keeps the grant alive; 90 unused days retire it', () => {
    const created = applyExtensionRecords(EMPTY_APP_ACCESS, { proposals: [proposal()], logs: [] }, { ...options, newId })
    const used = applyExtensionRecords(created.state, { proposals: [], logs: [log()] }, { ...options, newId })
    expect(used.state.grants[0]?.lastUsedAt).toBe('2026-08-30T02:00:00.000Z')
    const fresh = Date.parse('2026-08-30T02:00:00.000Z') + 1000
    expect(grantsForExtension(used.state, fresh)).toHaveLength(1)
    expect(grantsForExtension(used.state, fresh + GRANT_IDLE_MS)).toEqual([])
  })

  it('a revoked grant stays as a tombstone but is never sent to the extension again', () => {
    const created = applyExtensionRecords(EMPTY_APP_ACCESS, { proposals: [proposal()], logs: [] }, { ...options, newId })
    const revoked = revokeAppGrant(created.state, created.state.grants[0]!.id, options.now)
    expect(revoked.grants).toHaveLength(1)
    expect(revoked.grants[0]?.revokedAt).toBe(options.now)
    expect(grantsForExtension(revoked, Date.parse(options.now))).toEqual([])
    // A proposal arriving after revocation creates a new grant (the person ticked the box again).
    const again = applyExtensionRecords(revoked, { proposals: [proposal({ proposalId: '55555555-5555-4555-8555-555555555555' })], logs: [] }, { ...options, newId })
    expect(again.created).toHaveLength(1)
    expect(again.state.grants).toHaveLength(2)
  })

  it('§25.10.5: the audit log carries no secret and survives a round trip through the vault settings', () => {
    const result = applyExtensionRecords(EMPTY_APP_ACCESS, { proposals: [proposal()], logs: [log(), log({ id: '66666666-6666-4666-8666-666666666666', auto: false, result: 'DENIED', entryId: '', entryPath: '' })] }, { ...options, newId })
    const serialized = JSON.stringify(appAccessSettings(result.state))
    expect(serialized).not.toContain(SECRET)
    expect(serialized).not.toContain('password')
    const restored = readAppAccess(JSON.parse(serialized))
    expect(restored.grants).toHaveLength(1)
    expect(restored.logs).toHaveLength(2)
    expect(restored.logs[0]?.deviceId).toBe('pwa-local')
    // Importing a record twice does not duplicate it (history stays bounded if the extension dies before ack).
    const twice = applyExtensionRecords(result.state, { proposals: [], logs: [log()] }, { ...options, newId })
    expect(twice.state.logs).toHaveLength(2)
  })

  it('keeps one full offline extension batch encrypted even when it falls outside the visible history window', () => {
    const recent = Array.from({ length: MAX_DELIVERY_LOG }, (_, index) => log({
      id: `66666666-6666-4666-8666-${String(index).padStart(12, '0')}`,
      at: new Date(Date.parse(options.now) - index * 1000).toISOString(),
    }))
    const oldBatch = Array.from({ length: 50 }, (_, index) => log({
      id: `77777777-7777-4777-8777-${String(index).padStart(12, '0')}`,
      at: new Date(Date.parse(options.now) - (MAX_DELIVERY_LOG + index + 1) * 1000).toISOString(),
    }))
    const first = applyExtensionRecords({ grants: [], logs: recent }, { proposals: [], logs: oldBatch }, options)
    expect(first.state.logs).toHaveLength(MAX_STORED_DELIVERY_LOG)
    expect(oldBatch.every(item => first.state.logs.some(saved => saved.id === item.id))).toBe(true)
    const nextBatch = Array.from({ length: 50 }, (_, index) => log({
      id: `88888888-8888-4888-8888-${String(index).padStart(12, '0')}`,
      at: new Date(Date.UTC(2019, 0, 1, 0, 0, index)).toISOString(),
    }))
    const second = applyExtensionRecords(first.state, { proposals: [], logs: nextBatch }, options)
    expect(second.state.logs).toHaveLength(MAX_STORED_DELIVERY_LOG)
    expect(nextBatch.every(item => second.state.logs.some(saved => saved.id === item.id))).toBe(true)
  })

  it('a personal entry keeps its grant out of the shared document', () => {
    const entries = [entry('entry-fax', 'shared'), entry('entry-private', 'personal')]
    const created = applyExtensionRecords(EMPTY_APP_ACCESS, {
      proposals: [proposal(), proposal({ proposalId: '77777777-7777-4777-8777-777777777777', entryId: 'entry-private' })],
      logs: [log(), log({ id: '88888888-8888-4888-8888-888888888888', entryId: 'entry-private' })],
    }, { ...options, entries, newId })
    const split = splitAppAccessBySpace(entries, created.state)
    expect(split.shared.grants.map((grant) => grant.entryId)).toEqual(['entry-fax'])
    expect(split.personal.grants.map((grant) => grant.entryId)).toEqual(['entry-private'])
    expect(split.shared.logs).toHaveLength(1)
    expect(split.personal.logs).toHaveLength(1)
    // A record whose item's space is unknown falls back to personal, the narrower audience.
    const orphan = splitAppAccessBySpace([], created.state)
    expect(orphan.shared.grants).toEqual([])
    expect(orphan.personal.grants).toHaveLength(2)
  })

  it('malformed settings are dropped rather than trusted', () => {
    const state = readAppAccess({
      appGrants: [{ id: 'not-a-uuid', appId: 'fax-desktop', entryId: 'entry-fax', createdAt: '2026-08-30T00:00:00.000Z' },
        { id: '99999999-9999-4999-8999-999999999999', appId: 'BAD APP', entryId: 'entry-fax', createdAt: '2026-08-30T00:00:00.000Z' }],
      appDeliveryLog: [{ id: '99999999-9999-4999-8999-999999999999', at: 'never', appId: 'fax-desktop', result: 'DELIVERED' }],
    })
    expect(state.grants).toEqual([])
    expect(state.logs).toEqual([])
  })

  it('drops grants that already lapsed before live ones when the list is full, and never dates a use in the future', () => {
    const now = Date.parse(options.now)
    const live = applyExtensionRecords(EMPTY_APP_ACCESS, { proposals: [proposal()], logs: [] }, { ...options, newId }).state.grants[0]!
    const many = Array.from({ length: MAX_GRANTS }, (_, index) => ({ ...live, id: randomUUID(), appId: `other-app-${index}`,
      ...(index === 50 ? { createdAt: new Date(now - GRANT_IDLE_MS - 1).toISOString() } : {}) }))
    const result = applyExtensionRecords({ grants: many, logs: [] }, { proposals: [proposal()], logs: [log({ at: new Date(now + 86_400_000).toISOString() })] }, { ...options, newId })
    expect(result.state.grants).toHaveLength(MAX_GRANTS)
    expect(result.state.grants[0]?.id).toBe(many[0]!.id)
    expect(result.state.grants.some(grant => grant.id === many[50]!.id)).toBe(false)
    expect(result.state.grants.at(-1)?.lastUsedAt).toBe(options.now)
  })
})
