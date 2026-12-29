import { describe, expect, it } from 'vitest'
import type { VaultEntry } from '../vault/types'
import { cxfCoverage, exportCxf, importCxf } from './cxf'
import { importExportFile } from '../import/importFile'
import { totpConfigFromField } from '../../core/totp'
import otherProductExample from './fixtures/other-product-example.cxf?raw'

function field(purpose: VaultEntry['fields'][number]['purpose'], value: string) {
  return { id: crypto.randomUUID(), label: purpose, purpose, value, sensitive: purpose === 'passkey-private-key', autofill: false }
}

async function passkeyEntry(): Promise<VaultEntry> {
  const pair = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify'])
  const pkcs8 = new Uint8Array(await crypto.subtle.exportKey('pkcs8', pair.privateKey))
  const body = btoa(String.fromCharCode(...pkcs8)).match(/.{1,64}/gu)!.join('\n')
  return {
    id: crypto.randomUUID(), kind: 'passkey', title: 'Example passkey', description: '', environment: 'other', ownerLabel: '',
    tags: ['WebAuthn'], favorite: true, parentId: null, space: 'personal', url: '', createdAt: '2026-12-06T00:00:00.000Z',
    updatedAt: '2026-12-06T00:00:00.000Z', fields: [
      field('passkey-rp-id', 'example.com'), field('passkey-credential-id', 'AQID'), field('passkey-user-handle', 'BAUG'),
      field('passkey-private-key', `-----BEGIN PRIVATE KEY-----\n${body}\n-----END PRIVATE KEY-----`), field('passkey-username', 'alice@example.com'),
    ],
  }
}

/** A base32 one-time password seed made for this run. */
const SEED = Array.from(crypto.getRandomValues(new Uint8Array(32)), (byte) => 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'[byte & 31]).join('')

function entry(kind: VaultEntry['kind'], title: string, fields: VaultEntry['fields']): VaultEntry {
  return { id: crypto.randomUUID(), kind, title, description: '', environment: 'other', ownerLabel: '', tags: [], favorite: false,
    parentId: null, space: 'personal', url: '', createdAt: '2026-12-06T00:00:00Z', updatedAt: '2026-12-06T00:00:00Z', fields }
}

describe('CXF credential exchange', () => {
  it('carries the one-time password of a login through export and import as one login', () => {
    const login = entry('login', 'Portal', [field('username', 'alice'), field('password', crypto.randomUUID()),
      field('otp-secret', `otpauth://totp/Portal:alice?secret=${SEED}&issuer=Portal&algorithm=SHA256&digits=8&period=60`)])
    const text = exportCxf([login], { accountId: 'account', username: '', email: '' })
    expect(JSON.parse(text).accounts[0].items[0].credentials[1]).toEqual({ type: 'totp', secret: SEED, period: 60, digits: 8,
      username: 'alice', algorithm: 'sha256', issuer: 'Portal' })
    const batch = importCxf(text, [])
    expect(batch.unsupportedCredentials).toBe(0)
    expect(batch.rows).toHaveLength(1)
    expect(batch.rows[0]).toMatchObject({ name: 'Portal', username: 'alice' })
    expect(totpConfigFromField(batch.rows[0].totp!)).toEqual({ secret: SEED, algorithm: 'SHA256', digits: 8, period: 60, issuer: 'Portal', account: 'alice' })
  })

  it('carries a note through export and import', () => {
    const text = exportCxf([entry('note', 'Alarm', [field('note-body', 'line 1\nline 2')])], { accountId: 'account', username: '', email: '' })
    expect(JSON.parse(text).accounts[0].items[0].credentials).toEqual([{ type: 'note', content: { fieldType: 'string', value: 'line 1\nline 2' } }])
    expect(importCxf(text, []).rows[0]).toMatchObject({ kind: 'note', name: 'Alarm', itemValues: { 'note-body': 'line 1\nline 2' } })
  })

  it('counts what the file will not hold', async () => {
    const hotp = entry('login', 'Counter', [field('username', 'a'), field('password', 'b'),
      field('otp-secret', `otpauth://hotp/a?secret=${SEED}&counter=1`)])
    const entries = [await passkeyEntry(), hotp, entry('note', 'Note', [field('note-body', 'x')]), entry('card', 'Card', []), entry('group', 'Folder', [])]
    expect(cxfCoverage(entries)).toEqual({ written: 3, skipped: 1, oneTimePasswordsLost: 1 })
    const items = JSON.parse(exportCxf(entries, { accountId: 'account', username: '', email: '' })).accounts[0].items
    expect(items).toHaveLength(3)
    expect(items[1].credentials).toHaveLength(1)
  })

  it('names the passkey that cannot be written instead of talking about an import', async () => {
    const broken = { ...await passkeyEntry(), title: 'Broken one' }
    broken.fields = broken.fields.map((item) => item.purpose === 'passkey-credential-id' ? { ...item, value: '***' } : item)
    expect(() => exportCxf([broken], { accountId: 'account', username: '', email: '' })).toThrow(/Broken one.*書き出しを中止/u)
  })

  it('exports an official CXF 1.0 header and preserves passkey material through import', async () => {
    const source = await passkeyEntry()
    const text = exportCxf([source], { accountId: 'account', username: 'alice', email: 'alice@example.com' })
    const payload = JSON.parse(text)
    expect(payload).toMatchObject({ version: { major: 1, minor: 0 }, exporterRpId: 'key-vault.local', exporterDisplayName: 'KagiHub' })
    expect(payload.accounts[0].items[0].credentials[0]).toMatchObject({ type: 'passkey', credentialId: 'AQID', rpId: 'example.com', userHandle: 'BAUG' })
    expect(payload.accounts[0].items[0].credentials[0].key).not.toContain('PRIVATE KEY')
    const batch = importCxf(text, [])
    expect(batch.source).toBe('CXF')
    expect(batch.rows).toHaveLength(1)
    expect(batch.rows[0].kind).toBe('passkey')
    expect(batch.rows[0].itemValues).toMatchObject({ 'passkey-rp-id': 'example.com', 'passkey-credential-id': 'AQID', 'passkey-user-handle': 'BAUG' })
    expect(batch.rows[0].itemValues?.['passkey-private-key']).toMatch(/^-----BEGIN PRIVATE KEY-----/u)
  })

  it('keeps the passkey user name through export and import', async () => {
    const text = exportCxf([await passkeyEntry()], { accountId: 'account', username: 'alice', email: 'alice@example.com' })
    expect(JSON.parse(text).accounts[0].items[0].credentials[0].username).toBe('alice@example.com')
    expect(importCxf(text, []).rows[0].itemValues?.['passkey-username']).toBe('alice@example.com')
  })

  it('rejects the whole document when one passkey is malformed', () => {
    const malformed = JSON.stringify({ version: { major: 1, minor: 0 }, exporterRpId: 'other.example', exporterDisplayName: 'Other', timestamp: 1,
      accounts: [{ id: 'YQ', username: '', email: '', collections: [], items: [
        { id: 'MQ', title: 'valid', credentials: [{ type: 'passkey', credentialId: 'AQ', rpId: 'example.com', username: 'a', userDisplayName: 'A', userHandle: 'Ag', key: 'MAMCAQE' }] },
        { id: 'Mg', title: 'broken', credentials: [{ type: 'passkey', credentialId: '***', rpId: '', username: 'b', userDisplayName: 'B', userHandle: 'Ag', key: 'bad=' }] },
      ] }] })
    expect(() => importCxf(malformed, [])).toThrow(/CXF/u)
  })

  it('leaves out a passkey whose key is not ES256 and counts it', async () => {
    const source = await passkeyEntry()
    const text = exportCxf([source], { accountId: 'account', username: '', email: '' })
    const kinds = [
      await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-384' }, true, ['sign', 'verify']),
      await crypto.subtle.generateKey({ name: 'RSASSA-PKCS1-v1_5', modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' }, true, ['sign', 'verify']),
      await crypto.subtle.generateKey({ name: 'Ed25519' }, true, ['sign', 'verify']) as CryptoKeyPair,
    ]
    const root = JSON.parse(text)
    const [good] = root.accounts[0].items
    for (const pair of kinds) {
      const key = Buffer.from(await crypto.subtle.exportKey('pkcs8', pair.privateKey)).toString('base64url')
      root.accounts[0].items.push({ ...good, credentials: [{ ...good.credentials[0], credentialId: Buffer.from(crypto.randomUUID()).toString('base64url'), key }] })
    }
    const batch = importCxf(JSON.stringify(root), [])
    expect(batch.rows).toHaveLength(1)
    expect(batch.unsupportedCredentials).toBe(3)
  })

  it('marks an existing credential id as a duplicate without silently replacing it', async () => {
    const source = await passkeyEntry()
    const batch = importCxf(exportCxf([source], { accountId: 'account', username: '', email: '' }), [source])
    expect(batch.rows[0].duplicate).toBe('vault')
    expect(batch.rows[0].included).toBe(false)
  })

  it('round-trips a password login as the CXF BasicAuth dictionary', () => {
    const username = crypto.randomUUID(); const password = crypto.randomUUID()
    const login: VaultEntry = { id: crypto.randomUUID(), kind: 'login', title: 'Portal', description: '', environment: 'other', ownerLabel: '',
      tags: [], favorite: false, parentId: null, space: 'personal', url: 'https://portal.example/', createdAt: '2026-12-06T00:00:00Z',
      updatedAt: '2026-12-06T00:00:00Z', fields: [field('username', username), field('password', password)] }
    const text = exportCxf([login], { accountId: 'account', username: '', email: '' })
    expect(JSON.parse(text).accounts[0].items[0].credentials[0]).toEqual({ type: 'basic-auth',
      username: { fieldType: 'string', value: username }, password: { fieldType: 'concealed-string', value: password } })
    expect(importCxf(text, []).rows[0]).toMatchObject({ name: 'Portal', url: 'https://portal.example/', username, password })
  })

  it('reads a CXF File through the product file importer and reports unknown dictionaries', async () => {
    const batch = await importExportFile(new File([otherProductExample], 'other-product-example.json', { type: 'application/json' }), [])
    expect(batch.rows).toHaveLength(1)
    expect(batch.unsupportedCredentials).toBe(1)
  })
})
