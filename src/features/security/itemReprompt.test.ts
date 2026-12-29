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
import { buildExtensionCredentials } from '../../integrations/browserExtension'
import { draftToEntry } from '../vault/entryDraft'
import type { VaultEntry } from '../vault/types'
import {
  entriesForExtension,
  needsReprompt,
  quickActionNeedsReprompt,
  REPROMPT_GRACE_MS,
  RepromptGrants,
  verifyRepromptPassphrase,
  verifyUserKekForEnvelope,
} from './itemReprompt'

const at = '2026-12-02T01:00:00.000Z'
const common = { description: '', environment: 'other' as const, ownerLabel: '', tags: '', favorite: false, space: 'personal' as const, parentId: null }

function login(title: string, reprompt: boolean, space: VaultEntry['space'] = 'personal'): VaultEntry {
  return draftToEntry({ ...common, space, kind: 'login', title, url: `https://${title}.example.test/`, username: `${title}-user`,
    password: `pw-${crypto.randomUUID()}`, reprompt })
}

/** A clock the test moves by hand. */
function clock(start = Date.parse(at)) {
  let now = start
  return { now: () => now, advance: (ms: number) => { now += ms } }
}

describe('item re-prompt grants', () => {
  it('asks again for a marked item only, and not for an unmarked one', () => {
    const time = clock()
    const grants = new RepromptGrants(time.now)
    const marked = login('marked', true)
    const plain = login('plain', false)

    expect(needsReprompt(marked)).toBe(true)
    expect(needsReprompt(plain)).toBe(false)
    expect(grants.isConfirmed(marked)).toBe(false)
    expect(grants.isConfirmed(plain)).toBe(true)
  })

  it('keeps a confirmation for five minutes and then asks again', () => {
    const time = clock()
    const grants = new RepromptGrants(time.now)
    const marked = login('five', true)

    grants.grant(marked)
    expect(grants.isConfirmed(marked)).toBe(true)
    time.advance(REPROMPT_GRACE_MS - 1)
    expect(grants.isConfirmed(marked)).toBe(true)
    time.advance(1)
    expect(grants.isConfirmed(marked)).toBe(false)
    expect(REPROMPT_GRACE_MS).toBe(5 * 60 * 1000)
  })

  it('confirms one item only: another marked item, or the same id in the other space, still asks', () => {
    const time = clock()
    const grants = new RepromptGrants(time.now)
    const first = login('first', true)
    const second = login('second', true)
    const sameIdShared = { ...first, space: 'shared' as const }

    grants.grant(first)
    expect(grants.isConfirmed(first)).toBe(true)
    expect(grants.isConfirmed(second)).toBe(false)
    expect(grants.isConfirmed(sameIdShared)).toBe(false)
  })

  it('forgets every confirmation when the vault locks', () => {
    const time = clock()
    const grants = new RepromptGrants(time.now)
    const marked = login('locked', true)

    grants.grant(marked)
    grants.clear()
    expect(grants.isConfirmed(marked)).toBe(false)
    expect(grants.nextExpiry()).toBeUndefined()
  })

  it('names the next moment a confirmation runs out, and prunes it then', () => {
    const time = clock()
    const grants = new RepromptGrants(time.now)
    const early = login('early', true)
    const late = login('late', true)

    grants.grant(early)
    time.advance(60_000)
    grants.grant(late)
    expect(grants.nextExpiry()).toBe(Date.parse(at) + REPROMPT_GRACE_MS)
    time.advance(REPROMPT_GRACE_MS - 60_000)
    expect(grants.prune()).toBe(true)
    expect(grants.nextExpiry()).toBe(Date.parse(at) + 60_000 + REPROMPT_GRACE_MS)
    expect(grants.prune()).toBe(false)
  })
})

describe('what the browser extension receives', () => {
  it('leaves a marked item out until it is confirmed, and drops it again after five minutes', () => {
    const time = clock()
    const grants = new RepromptGrants(time.now)
    const marked = login('extension-marked', true)
    const plain = login('extension-plain', false)
    const secret = marked.fields.find((field) => field.purpose === 'password')!.value

    const before = buildExtensionCredentials(entriesForExtension([marked, plain], grants))
    expect(before.map((item) => item.title)).toEqual(['extension-plain'])
    expect(JSON.stringify(before)).not.toContain(secret)

    grants.grant(marked)
    const during = buildExtensionCredentials(entriesForExtension([marked, plain], grants))
    expect(during.map((item) => item.title).sort()).toEqual(['extension-marked', 'extension-plain'])

    time.advance(REPROMPT_GRACE_MS)
    const after = buildExtensionCredentials(entriesForExtension([marked, plain], grants))
    expect(after.map((item) => item.title)).toEqual(['extension-plain'])
  })
})

describe('quick access actions', () => {
  it('asks before copying the password or the one-time code or typing, but not for the login ID or the site', () => {
    const time = clock()
    const grants = new RepromptGrants(time.now)
    const marked = login('quick', true)

    for (const action of ['password', 'totp', 'desktop-auto-type'] as const) expect(quickActionNeedsReprompt(marked, action, grants)).toBe(true)
    for (const action of ['username', 'site'] as const) expect(quickActionNeedsReprompt(marked, action, grants)).toBe(false)
    grants.grant(marked)
    expect(quickActionNeedsReprompt(marked, 'password', grants)).toBe(false)
    expect(quickActionNeedsReprompt(login('quick-plain', false), 'password', grants)).toBe(false)
  })
})

async function realVault() {
  const keyFile = await generateKeyFile()
  const keyFileSecret = await readKeyFileSecret(keyFile)
  const passphrase = `vault-${crypto.randomUUID()}`
  const derived = await deriveUserKek(passphrase, keyFileSecret, { memoryKiB: 19 * 1024, iterations: 2 })
  const userId = crypto.randomUUID(), vaultId = crypto.randomUUID(), spaceId = crypto.randomUUID()
  const dek = generateSpaceDek()
  const document: VaultDocument = {
    schemaVersion: 1, vaultId, spaceId, name: '再確認の試験の金庫', createdAt: at, updatedAt: at,
    entries: [], tombstones: [], changes: [], settings: {},
  }
  const wrapped = await wrapSpaceKey(dek, derived.key, 'user', userId, vaultId)
  const envelope = await encryptVaultDocument(document, dek, [wrapped], derived.kdf)
  keyFileSecret.fill(0); dek.fill(0)
  return { keyFile, passphrase, userKek: derived.key, userId, envelope }
}

describe('checking the person before showing a marked item', () => {
  it('accepts the vault passphrase with the key file through the real key derivation, and refuses a wrong one', async () => {
    const vault = await realVault()

    expect(await verifyRepromptPassphrase(vault.passphrase, vault.keyFile, vault.envelope, vault.userId)).toBe(true)
    expect(await verifyRepromptPassphrase(`wrong-${crypto.randomUUID()}`, vault.keyFile, vault.envelope, vault.userId)).toBe(false)
    expect(await verifyRepromptPassphrase(vault.passphrase, await generateKeyFile(), vault.envelope, vault.userId)).toBe(false)
    expect(await verifyRepromptPassphrase('', vault.keyFile, vault.envelope, vault.userId)).toBe(false)
    vault.userKek.fill(0)
  })

  it('accepts the user key that Windows Hello opens only when it unwraps this vault', async () => {
    const vault = await realVault()
    const other = await realVault()

    expect(await verifyUserKekForEnvelope(vault.userKek, vault.envelope, vault.userId)).toBe(true)
    expect(await verifyUserKekForEnvelope(other.userKek, vault.envelope, vault.userId)).toBe(false)
    expect(await verifyUserKekForEnvelope(vault.userKek, vault.envelope, crypto.randomUUID())).toBe(false)
    vault.userKek.fill(0); other.userKek.fill(0)
  })
})
