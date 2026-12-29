import { describe, expect, it } from 'vitest'
import {
  deriveUserKek, encryptVaultDocument, generateKeyFile, generateSpaceDek, readKeyFileSecret, toBase64Url, wrapSpaceKey,
  type KeyFileV1,
} from '../../core'
import { documentFor, type SpaceSession, type VaultSession } from '../../storage/vaultPersistence'
import type { VaultSyncConfig } from '../../sync/vaultSync'
import { setLocale } from '../../i18n/translate'
import { draftToEntry } from '../vault/entryDraft'
import type { SpaceKind } from '../vault/types'
import { collectEmergencyKitFacts, kitDeviceName } from './emergencyKit'

const PASSPHRASE = `kit-pass-${crypto.randomUUID()}`
const ENTRY_PASSWORD = `kit-entry-${crypto.randomUUID()}`
const DEVICE_TOKEN = `kit-token-${crypto.randomUUID()}`
const USER_ID = `kit-user-${crypto.randomUUID()}`
const SPACE_IDS: Record<SpaceKind, string> = { shared: crypto.randomUUID(), personal: crypto.randomUUID() }
const SYNC_USER = `kit-sync-user-${crypto.randomUUID().slice(0, 8)}`
const SYNC_PASSWORD = `kit-sync-pass-${crypto.randomUUID()}`

/** A sync URL that carries a user name and password, built at run time so no credential sits in the source. */
function syncUrlWithUserinfo(): string {
  const url = new URL('https://sync.example.test:8443/key-vault/api?token=leak#frag')
  url.username = SYNC_USER
  url.password = SYNC_PASSWORD
  return url.href
}

/** Builds a real unlocked session: real Argon2id KEK from passphrase + key file, real AES-GCM envelopes. */
async function realUnlockedSession(keyFile: KeyFileV1): Promise<VaultSession> {
  const secret = await readKeyFileSecret(keyFile)
  const derived = await deriveUserKek(PASSPHRASE, secret, { memoryKiB: 19 * 1024, iterations: 2, parallelism: 1 })
  const space = async (kind: SpaceKind): Promise<SpaceSession> => {
    const dek = generateSpaceDek()
    const entry = draftToEntry({
      kind: 'login', title: '銀行', url: 'https://bank.example.jp/login', username: 'taro', password: ENTRY_PASSWORD,
      description: '', environment: 'local', ownerLabel: '', tags: '', favorite: false, parentId: null, space: kind,
    })
    const document = documentFor(kind, [entry], SPACE_IDS[kind])
    const wrapped = await wrapSpaceKey(dek, derived.key, 'user', USER_ID, document.vaultId)
    const envelope = await encryptVaultDocument(document, dek, [wrapped], derived.kdf)
    return { dek, envelope, revision: 1 }
  }
  const session: VaultSession = {
    identity: { organizationId: crypto.randomUUID(), userId: USER_ID, ownerUserId: USER_ID, role: 'owner', spaceIds: SPACE_IDS },
    shared: await space('shared'),
    personal: await space('personal'),
  }
  secret.fill(0)
  return session
}

function syncConfigFor(session: VaultSession): VaultSyncConfig {
  const binding = (kind: SpaceKind) => ({
    remoteRevision: 4, payloadHash: session[kind].envelope.payloadHash,
    baseEnvelope: session[kind].envelope,
  })
  return {
    version: 1, baseUrl: syncUrlWithUserinfo(),
    deviceToken: DEVICE_TOKEN, spaces: { shared: binding('shared'), personal: binding('personal') },
  }
}

describe('collectEmergencyKitFacts', () => {
  it('keeps only the printable facts of a real unlocked vault', async () => {
    const keyFile = await generateKeyFile()
    const session = await realUnlockedSession(keyFile)
    const facts = collectEmergencyKitFacts({
      now: new Date('2026-12-02T03:00:00.000Z'), deviceName: '  事務所の PC  ', session,
      syncConfig: syncConfigFor(session),
      keyFile: { name: 'C:\\Users\\someone\\Keys\\会社.kvkey', value: keyFile },
      windowsHelloEnabled: true,
    })
    expect(facts).toEqual({
      createdOn: '2026年12月2日', deviceName: '事務所の PC', role: '所有者',
      spaces: ['個人の金庫', '共有の金庫'], syncHost: 'sync.example.test:8443',
      keyFileName: '会社.kvkey', windowsHello: true,
    })
  })

  it('never carries the passphrase, key file, DEK, ciphertext, token or entry values', async () => {
    const keyFile = await generateKeyFile()
    const session = await realUnlockedSession(keyFile)
    const config = syncConfigFor(session)
    const printed = JSON.stringify(collectEmergencyKitFacts({
      now: new Date('2026-12-02T03:00:00.000Z'), deviceName: '事務所', session, syncConfig: config,
      keyFile: { name: '会社.kvkey', value: keyFile }, windowsHelloEnabled: false,
    }))
    const forbidden = [
      PASSPHRASE, ENTRY_PASSWORD, DEVICE_TOKEN, SYNC_PASSWORD, SYNC_USER, 'token=leak', '/key-vault/api',
      keyFile.keyData, keyFile.keyId, keyFile.checksum,
      toBase64Url(session.shared.dek), toBase64Url(session.personal.dek),
      session.shared.envelope.payload.ciphertext, session.personal.envelope.payload.ciphertext,
      session.shared.envelope.wrappedKeys[0]!.ciphertext, session.shared.envelope.vaultId,
    ]
    for (const value of forbidden) expect(printed).not.toContain(value)
  })

  it('says the key file is in use without a name when the browser did not keep one', async () => {
    const keyFile = await generateKeyFile()
    const session = await realUnlockedSession(keyFile)
    const facts = collectEmergencyKitFacts({ now: new Date('2026-12-02T03:00:00.000Z'), session, windowsHelloEnabled: false })
    expect(facts.keyFileName).toBeNull()
    expect(facts.syncHost).toBeNull()
    expect(facts.deviceName).toBe('この端末')
    expect(facts.windowsHello).toBe(false)
  })
})

describe('kitDeviceName', () => {
  it('trims, falls back to この端末 and keeps at most 100 characters', () => {
    expect(kitDeviceName('   ')).toBe('この端末')
    expect(kitDeviceName(' 受付の PC ')).toBe('受付の PC')
    expect(kitDeviceName('あ'.repeat(150))).toHaveLength(100)
  })

  it('starts the English fallback with a capital, as it stands alone on the sheet', () => {
    setLocale('en')
    try { expect(kitDeviceName('')).toBe('This device') } finally { setLocale('ja') }
  })
})
