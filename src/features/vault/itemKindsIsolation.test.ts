import { describe, expect, it } from 'vitest'
import { decryptVaultEnvelope, encryptVaultDocument, generateSpaceDek, mergeVaultDocuments, projectSearchMetadata } from '../../core'
import { buildExtensionCredentials } from '../../integrations/browserExtension'
import { documentFor, viewEntriesFromDocument } from '../../storage/vaultPersistence'
import { checkPasswordBreaches } from '../security/breachCheck'
import { buildPasswordAgeAudit, passwordAge } from '../security/passwordAge'
import { buildPasswordAudit, findEntrySecurityIssues } from '../security/passwordSecurity'
import { buildSiteBreachAudit } from '../security/siteBreaches'
import { buildTwoFactorAudit } from '../security/twoFactorSites'
import { draftToEntry } from './entryDraft'
import { itemFieldValue } from './itemKinds'
import { buildOutline } from './organize'
import { selectionAfterTreeChoice } from './selection'
import type { EntryDraft, VaultEntry } from './types'

const VISA = '4' + '1'.repeat(15)
const secret = crypto.randomUUID()

function item(kind: 'note' | 'card' | 'identity' | 'license' | 'bank' | 'wifi' | 'server' | 'env' | 'ssh-key', itemValues: EntryDraft['itemValues']): VaultEntry {
  const saved = draftToEntry({ kind, title: `試験の${kind}`, url: '', username: '', password: '', parentId: null, description: '',
    environment: 'other', ownerLabel: '', tags: '', favorite: false, space: 'personal', itemValues })
  // A hostile or hand-edited document could still carry a URL and a password field on an item:
  // the kind alone must keep it away from every login path.
  return { ...saved, url: 'https://example.test/login', fields: [...saved.fields,
    { id: 'pw-' + kind, label: 'パスワード', purpose: 'password', value: secret, sensitive: true, autofill: true }] }
}

const items = [
  item('note', { 'note-body': '金庫の暗証は別の紙' }),
  item('card', { 'card-holder': 'TARO YAMADA', 'card-number': VISA, 'card-cvc': '123', 'card-expiry': '03/2027' }),
  item('identity', { 'id-type': '介護福祉士', 'id-name': '山田 太郎', 'id-number': 'R-0001', 'id-expiry': '2027-03-31' }),
  item('license', { 'license-product': '描画ソフト', 'license-key': secret, 'license-registered-name': '制作室', 'license-expiry': '2027-04-01' }),
  item('bank', { 'bank-name': '試験銀行', 'bank-branch': '中央支店', 'bank-account-type': '普通', 'bank-account-number': '12-34-56', 'bank-pin': '0420' }),
  item('wifi', { 'wifi-ssid': '作業場', 'wifi-security': 'WPA3-Personal', 'wifi-password': secret }),
  item('server', { 'server-type': 'PostgreSQL', 'server-host': 'db.internal.test', 'server-port': '5432', 'server-database': 'vault', 'server-username': 'operator', 'server-password': secret }),
  // The environment-variable item: neither the variable's name nor its value may reach an AI or the extension.
  item('env', { 'env-name': 'KV_ISOLATION_NAME', 'env-value': 'kv-isolation-value' }),
  item('ssh-key', { 'ssh-private-key': secret, 'ssh-public-key': 'ssh-ed25519 public', 'ssh-fingerprint': 'SHA256:mark', 'ssh-key-type': 'ssh-ed25519' }),
]

describe('new item kinds never reach login paths', () => {
  it('the browser extension (autofill, Auto-Type, extra fields) gets none of them', () => {
    expect(buildExtensionCredentials(items)).toEqual([])
  })

  it('password checks, age, site breach and 2FA audits skip them', () => {
    expect(buildPasswordAudit(items)).toEqual([])
    expect(buildPasswordAgeAudit(items, new Date(2030, 0, 1))).toEqual([])
    for (const entry of items) {
      expect(findEntrySecurityIssues(entry, items)).toEqual([])
      expect(passwordAge(entry)).toBeNull()
    }
    expect(buildSiteBreachAudit(items, [{ name: 'Example', title: 'Example', domain: 'example.test', breachDate: '2030-01-01',
      addedDate: '2030-01-02T00:00:00Z', passwords: true }])).toEqual([])
    expect(buildTwoFactorAudit(items, [{ name: 'Example', domains: ['example.test'] }])).toEqual([])
  })

  it('the password breach lookup sends nothing for them', async () => {
    const report = await checkPasswordBreaches(items)
    expect(report).toMatchObject({ checked: 0, failed: 0, breached: [] })
  })

  it('the search projection given to AI and the extension holds none of them', () => {
    for (const entry of items) {
      expect(projectSearchMetadata({ kind: entry.kind, title: entry.title, urls: [{ id: 'u', url: entry.url, mode: 'exact' }] })).toBeNull()
    }
  })

  it('the outline handed to an AI for tidying the vault leaves them out', () => {
    const folder = { ...items[0]!, id: 'folder', kind: 'group' as const, title: 'フォルダ', fields: [] }
    const outline = buildOutline([folder, ...items], 'personal', '2030-01-01T00:00:00Z')
    expect(outline.entries.map(entry => entry.kind)).toEqual(['group'])
    expect(JSON.stringify(outline)).not.toContain('試験の')
    expect(JSON.stringify(outline)).not.toContain('KV_ISOLATION_NAME')
  })

  it('opening an item from the tree shows its detail, as a login does', () => {
    expect(selectionAfterTreeChoice('x', 'card')).toEqual({ selectedId: 'x', detailId: 'x', mobileView: 'detail' })
  })
})

describe('new item kinds survive save, lock and sync', () => {
  const clean = items.map(entry => ({ ...entry, url: '', fields: entry.fields.filter(field => field.purpose !== 'password') }))

  it('round-trips through the encrypted document', async () => {
    const document = documentFor('personal', clean, 'space-personal')
    const dek = generateSpaceDek()
    const kdf = { name: 'argon2id' as const, salt: 'salt', userKekSalt: 'kek', memoryKiB: 8, iterations: 1, parallelism: 1 }
    const envelope = await encryptVaultDocument(document, dek, [], kdf)
    const reopened = viewEntriesFromDocument(await decryptVaultEnvelope(envelope, dek), 'personal')
    expect(reopened.map(entry => entry.kind)).toEqual(['note', 'card', 'identity', 'license', 'bank', 'wifi', 'server', 'env', 'ssh-key'])
    expect(itemFieldValue(reopened[1]!, 'card-number')).toBe(VISA)
    expect(itemFieldValue(reopened[2]!, 'id-expiry')).toBe('2027-03-31')
    expect(itemFieldValue(reopened[3]!, 'license-key')).toBe(secret)
    expect(itemFieldValue(reopened[4]!, 'bank-account-number')).toBe('12-34-56')
    expect(itemFieldValue(reopened[5]!, 'wifi-password')).toBe(secret)
    expect(itemFieldValue(reopened[6]!, 'server-password')).toBe(secret)
    expect(reopened.map(entry => entry.fields)).toEqual(clean.map(entry => entry.fields))
  })

  it('merges two devices that changed different fields of the same card', () => {
    const base = documentFor('personal', clean, 'space-personal')
    const edit = (purpose: string, value: string) => documentFor('personal', clean.map(entry => entry.kind !== 'card' ? entry : {
      ...entry, fields: entry.fields.map(field => field.purpose === purpose ? { ...field, value } : field) }), 'space-personal', base)
    const local = edit('card-expiry', '04/2031')
    const remote = edit('card-cvc', '999')
    const merged = mergeVaultDocuments(base, local, remote)
    expect(merged.conflicts).toEqual([])
    const card = viewEntriesFromDocument(merged.document, 'personal').find(entry => entry.kind === 'card')!
    expect(itemFieldValue(card, 'card-expiry')).toBe('04/2031')
    expect(itemFieldValue(card, 'card-cvc')).toBe('999')
  })
})
