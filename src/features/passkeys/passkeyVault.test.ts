import { describe, expect, it } from 'vitest'
import { createPasskeyCredential } from './webauthn'
import { createPasskeyEntry, findPasskeyCandidates, updatePasskeyCounter } from './passkeyVault'

const bytes = (length: number) => crypto.getRandomValues(new Uint8Array(length))
const b64 = (value: Uint8Array) => Buffer.from(value).toString('base64url')

describe('passkey vault workflow', () => {
  it('WebCrypto で作った資格情報を C3 の欄へ保存し、同じサイトだけを選ぶ', async () => {
    const rpId = 'login.example.test'
    const userHandle = b64(bytes(16))
    const created = await createPasskeyCredential({
      rpId, origin: `https://${rpId}`, challenge: b64(bytes(32)), userHandle, username: '利用者', userVerification: true,
    })
    const entry = createPasskeyEntry({ rpId, username: '利用者', userHandle }, created, 'personal')

    expect(entry.environment).toBe('other')
    expect(findPasskeyCandidates([entry], { rpId, allowCredentials: [created.credentialId] })).toEqual([entry])
    expect(findPasskeyCandidates([entry], { rpId: 'other.example.test', allowCredentials: [] })).toEqual([])
    expect(entry.fields.find(field => field.purpose === 'passkey-private-key')?.value).toBe(created.privateKeyPem)
    expect(entry.fields.find(field => field.purpose === 'passkey-private-key')?.sensitive).toBe(true)
  })

  it('署名回数だけを更新し、秘密鍵を変えない', async () => {
    const rpId = 'login.example.test'
    const created = await createPasskeyCredential({
      rpId, origin: `https://${rpId}`, challenge: b64(bytes(32)), userHandle: b64(bytes(16)), username: '利用者', userVerification: true,
    })
    const entry = createPasskeyEntry({ rpId, username: '利用者', userHandle: b64(bytes(16)) }, created, 'personal')
    const updated = updatePasskeyCounter(entry, 1)

    expect(updated.fields.find(field => field.purpose === 'passkey-sign-count')?.value).toBe('1')
    expect(updated.fields.find(field => field.purpose === 'passkey-private-key')?.value).toBe(created.privateKeyPem)
  })
})
