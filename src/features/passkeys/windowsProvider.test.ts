import { describe, expect, it } from 'vitest'
import type { VaultEntry } from '../vault/types'
import { createPasskeyForClientDataHash } from './webauthn'
import { providerCredentials, providerCredentialsKey, providerErrorText, toBase64Url } from './windowsProvider'

const at = '2026-12-04T02:50:00.000Z'

function passkeyEntry(title: string, values: Record<string, string>): VaultEntry {
  return {
    id: crypto.randomUUID(), parentId: null, kind: 'passkey', title, description: '', environment: 'cloud', ownerLabel: '', url: '',
    fields: Object.entries(values).map(([purpose, value]) => ({ id: crypto.randomUUID(), label: purpose, purpose, value, sensitive: purpose === 'passkey-private-key', autofill: false })),
    tags: [], favorite: false, createdAt: at, updatedAt: at, space: 'personal',
  } as VaultEntry
}

describe('the passkey list Windows is given', () => {
  it('carries the ids of a passkey the vault really made, and never its private key', async () => {
    const userHandle = 'AAECAwQFBgcICQoLDA0ODw'
    const made = await createPasskeyForClientDataHash({
      rpId: 'bank.example.test', clientDataHash: 'A'.repeat(43), userHandle, username: 'alice@example.test', userVerification: true,
    })
    const entry = passkeyEntry('Example Bank', {
      'passkey-rp-id': 'bank.example.test', 'passkey-username': 'alice@example.test', 'passkey-user-handle': userHandle,
      'passkey-credential-id': made.credentialId, 'passkey-private-key': made.privateKeyPem, 'passkey-sign-count': '0',
    })
    const rows = providerCredentials([entry])
    expect(rows).toEqual([{
      credential_id: made.credentialId, rp_id: 'bank.example.test', rp_name: 'Example Bank',
      user_id: userHandle, user_name: 'alice@example.test', user_display_name: 'alice@example.test',
    }])
    expect(JSON.stringify(rows)).not.toContain('PRIVATE KEY')
  })

  it('turns imported standard base64 into base64url and skips broken or repeated passkeys', () => {
    expect(toBase64Url(' ab+/cd== ')).toBe('ab-_cd')
    const imported = passkeyEntry('', { 'passkey-rp-id': 'shop.example.test', 'passkey-user-handle': 'dXNlcg==', 'passkey-credential-id': 'q+/w', 'passkey-username': 'bob' })
    const repeated = passkeyEntry('again', { 'passkey-rp-id': 'shop.example.test', 'passkey-user-handle': 'dXNlcg', 'passkey-credential-id': 'q-_w' })
    const noSite = passkeyEntry('x', { 'passkey-user-handle': 'dXNlcg', 'passkey-credential-id': 'zz' })
    const notBase64 = passkeyEntry('y', { 'passkey-rp-id': 'a.test', 'passkey-user-handle': 'u', 'passkey-credential-id': 'not base64!' })
    const login = { ...passkeyEntry('login', { 'passkey-rp-id': 'a.test', 'passkey-user-handle': 'u', 'passkey-credential-id': 'c' }), kind: 'login' } as VaultEntry
    const rows = providerCredentials([imported, repeated, noSite, notBase64, login])
    expect(rows).toEqual([{ credential_id: 'q-_w', rp_id: 'shop.example.test', rp_name: 'shop.example.test', user_id: 'dXNlcg', user_name: 'bob', user_display_name: 'bob' }])
  })

  it('gives the same key for the same list in any order', () => {
    const a = passkeyEntry('A', { 'passkey-rp-id': 'a.test', 'passkey-user-handle': 'dQ', 'passkey-credential-id': 'YQ' })
    const b = passkeyEntry('B', { 'passkey-rp-id': 'b.test', 'passkey-user-handle': 'dQ', 'passkey-credential-id': 'Yg' })
    expect(providerCredentialsKey(providerCredentials([a, b]))).toBe(providerCredentialsKey(providerCredentials([b, a])))
  })
})

describe('what the user reads when switching fails', () => {
  it('tells them to turn on Developer Mode and passes on what Windows said', () => {
    expect(providerErrorText('PASSKEY_PROVIDER_NEEDS_DEVELOPER_MODE')).toContain('開発者モード')
    expect(providerErrorText('PASSKEY_PROVIDER_PACKAGE 展開に失敗しました 0x80073D2B')).toBe('Windows が登録を断りました。展開に失敗しました 0x80073D2B')
    expect(providerErrorText(undefined)).toContain('理由不明')
  })
})
