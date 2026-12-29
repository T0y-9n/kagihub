import assert from 'node:assert/strict'
import { test } from 'node:test'
import { credentialFromWire, requestFromPublicKey } from './passkey-protocol.js'

const toBase64url = value => Buffer.from(value).toString('base64url')

test('create の実 ArrayBuffer を native host に渡せる形へ変換する', () => {
  const challenge = crypto.getRandomValues(new Uint8Array(32))
  const userId = crypto.getRandomValues(new Uint8Array(16))
  const request = requestFromPublicKey('create', {
    rp: { id: 'login.example.test', name: 'Example' },
    user: { id: userId, name: '利用者', displayName: '利用者' },
    challenge,
    pubKeyCredParams: [{ type: 'public-key', alg: -7 }],
    authenticatorSelection: { userVerification: 'required' },
  }, 'https://login.example.test')

  assert.equal(request.type, 'passkey.create')
  assert.equal(request.challenge, toBase64url(challenge))
  assert.equal(request.user_handle, toBase64url(userId))
  assert.equal(request.user_verification, true)
})

test('native host の実 WebAuthn バイト列を頁が使う資格情報へ戻す', () => {
  const rawId = crypto.getRandomValues(new Uint8Array(32))
  const clientDataJSON = crypto.getRandomValues(new Uint8Array(48))
  const authenticatorData = crypto.getRandomValues(new Uint8Array(37))
  const signature = crypto.getRandomValues(new Uint8Array(70))
  const userHandle = crypto.getRandomValues(new Uint8Array(16))
  const credential = credentialFromWire('get', {
    id: toBase64url(rawId), rawId: toBase64url(rawId), type: 'public-key', authenticatorAttachment: 'platform',
    response: {
      clientDataJSON: toBase64url(clientDataJSON), authenticatorData: toBase64url(authenticatorData),
      signature: toBase64url(signature), userHandle: toBase64url(userHandle),
    },
    clientExtensionResults: {},
  })

  assert.deepEqual(Buffer.from(credential.rawId), Buffer.from(rawId))
  assert.deepEqual(Buffer.from(credential.response.signature), Buffer.from(signature))
  assert.deepEqual(Buffer.from(credential.response.userHandle), Buffer.from(userHandle))
  assert.deepEqual(credential.getClientExtensionResults(), {})
  assert.equal(credential.toJSON().response.signature, toBase64url(signature))
})
