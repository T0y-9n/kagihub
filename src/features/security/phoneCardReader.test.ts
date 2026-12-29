import { describe, expect, it } from 'vitest'
import { createShareRelay } from '../../../share-relay/relay.mjs'
import {
  decryptVaultEnvelope,
  deriveUserKek,
  encryptVaultDocument,
  fromBase64Url,
  generateSpaceDek,
  randomBytes,
  toBase64Url,
  unwrapSpaceKey,
  wrapSpaceKey,
  type VaultDocument,
} from '../../core'
import {
  certificatePublicKey,
  myNumberCardMessage,
  MyNumberCardReaderError,
  openMyNumberCard,
  sealMyNumberCard,
  withMyNumberCard,
} from './myNumberCardUnlock'
import {
  answerCardBoxAsPhone,
  cardBoxAccessToken,
  cardBoxDeadline,
  cardBoxQrText,
  parseCardBoxQr,
  phoneCardReader,
  phoneUnlockCards,
  sealCardBox,
} from './phoneCardReader'

// A real share relay on a loopback port, the PC's reader and the phone's side (the reference the iPhone app follows)
// talk over real HTTP. The card is a real RSA-2048 key: the JPKI user-authentication key signs the SHA-256 DigestInfo
// with PKCS#1 v1.5, which is what WebCrypto's RSASSA-PKCS1-v1_5 computes, so the bytes are the same as a card's.

function der(tag: number, ...parts: Uint8Array[]): Uint8Array {
  const length = parts.reduce((total, part) => total + part.length, 0)
  const head = length < 0x80 ? [tag, length] : length < 0x100 ? [tag, 0x81, length] : [tag, 0x82, length >> 8, length & 0xff]
  const out = new Uint8Array(head.length + length)
  out.set(head)
  let offset = head.length
  for (const part of parts) { out.set(part, offset); offset += part.length }
  return out
}

/** An X.509-shaped certificate around the key (the PC reads only its SubjectPublicKeyInfo, like the card's). */
function certificateFor(spki: Uint8Array): Uint8Array {
  const name = der(0x30, der(0x31, der(0x30, der(0x06, new Uint8Array([0x55, 0x04, 0x03])), der(0x0c, new TextEncoder().encode('JPKI test')))))
  const algorithm = der(0x30, der(0x06, new Uint8Array([0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b])), der(0x05))
  const validity = der(0x30, der(0x17, new TextEncoder().encode('261204000000Z')), der(0x17, new TextEncoder().encode('311204000000Z')))
  const tbs = der(0x30, der(0xa0, der(0x02, new Uint8Array([2]))), der(0x02, new Uint8Array([1])), algorithm, name, validity, name, spki)
  return der(0x30, tbs, algorithm, der(0x03, new Uint8Array([0, 1, 2, 3])))
}

async function card(pinTriesLeft?: number) {
  const pair = await crypto.subtle.generateKey(
    { name: 'RSASSA-PKCS1-v1_5', modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' },
    true, ['sign', 'verify'],
  )
  const spki = new Uint8Array(await crypto.subtle.exportKey('spki', pair.publicKey))
  const signed: Uint8Array[] = []
  return {
    spki,
    signed,
    certificate: async () => certificateFor(spki),
    sign: async (message: Uint8Array) => {
      if (pinTriesLeft !== undefined) throw new Error(`PIN_WRONG:${pinTriesLeft}`)
      signed.push(message)
      return new Uint8Array(await crypto.subtle.sign('RSASSA-PKCS1-v1_5', pair.privateKey, message as BufferSource))
    },
  }
}

async function withRelay(run: (origin: string) => Promise<void>) {
  const relay = createShareRelay({ argon2Path: undefined })
  const port = await relay.listen(0, '127.0.0.1')
  try { await run(`http://127.0.0.1:${port}`) } finally { await relay.close() }
}

/** Waits for the PC to show its QR, then lets the phone answer it. */
function phoneAnswers(card: Parameters<typeof answerCardBoxAsPhone>[1]) {
  let qr!: (text: string) => void
  const shown = new Promise<string>(resolve => { qr = resolve })
  const answered = shown.then(text => answerCardBoxAsPhone(text, card))
  return { onQr: (text: string) => qr(text), answered, shown }
}

async function realVault() {
  const target = { vaultId: crypto.randomUUID(), userId: crypto.randomUUID() }
  const derived = await deriveUserKek(crypto.randomUUID(), randomBytes(32))
  const dek = generateSpaceDek()
  const marker = crypto.randomUUID()
  const document: VaultDocument = {
    schemaVersion: 1, vaultId: target.vaultId, spaceId: crypto.randomUUID(), name: marker,
    createdAt: '2026-12-04T00:00:00.000Z', updatedAt: '2026-12-04T00:00:00.000Z', entries: [], tombstones: [], changes: [], settings: {},
  }
  const envelope = await encryptVaultDocument(document, dek, [await wrapSpaceKey(dek, derived.key, 'user', target.userId, target.vaultId)], derived.kdf)
  return { target, userKek: derived.key, envelope, marker }
}

describe('reading the My Number card with an iPhone', () => {
  it('registers a card read on the phone, then opens the real vault with it, the PIN never reaching the PC', async () => {
    await withRelay(async origin => {
      const vault = await realVault()
      const phoneCard = await card()

      // Registration: the PC asks the phone to sign a fresh challenge with whichever card is held to it.
      const challenge = randomBytes(32)
      const register = phoneAnswers(phoneCard)
      const registering = phoneCardReader({ relayUrl: origin, onQr: register.onQr })
      expect(registering.pinOnPhone).toBe(true)
      const signed = await registering.sign(myNumberCardMessage(vault.target, challenge), '')
      expect(await register.answered).toBe('answered')
      const entry = await sealMyNumberCard({
        ...vault.target, label: 'iPhone で読んだカード', challenge, publicKey: certificatePublicKey(signed.certificate),
        signature: signed.signature, userKek: vault.userKek, createdAt: '2026-12-04T03:00:00.000Z',
      })
      const record = withMyNumberCard(null, vault.target, entry)

      // Unlock: the PC asks for the registered card's message; certificate() then sign() is the order the app uses.
      const unlock = phoneAnswers(phoneCard)
      const reader = phoneCardReader({ relayUrl: origin, unlockCards: phoneUnlockCards(vault.target, record), onQr: unlock.onQr })
      const certificate = await reader.certificate()
      const again = await reader.sign(myNumberCardMessage(vault.target, fromBase64Url(entry.challenge)), '')
      expect(await unlock.answered).toBe('answered')
      const userKek = await openMyNumberCard(record, vault.target, certificatePublicKey(certificate), again.signature)
      const dek = await unwrapSpaceKey(vault.envelope.wrappedKeys[0]!, userKek, vault.target.vaultId)
      expect((await decryptVaultEnvelope(vault.envelope, dek)).name).toBe(vault.marker)
      // The card signed exactly the two Key Vault messages and nothing else.
      expect(phoneCard.signed.map(message => toBase64Url(message))).toEqual([
        toBase64Url(myNumberCardMessage(vault.target, challenge)), entry.challenge && toBase64Url(myNumberCardMessage(vault.target, fromBase64Url(entry.challenge))),
      ])
    })
  }, 30_000)

  it('picks the registered card the phone holds and tells the PC when it is another card', async () => {
    await withRelay(async origin => {
      const vault = await realVault()
      const registered = await card()
      const other = await card()
      const cards = [{ publicKey: toBase64Url(registered.spki), message: myNumberCardMessage(vault.target, randomBytes(32)) }]
      const wrongCard = phoneAnswers(other)
      const reader = phoneCardReader({ relayUrl: origin, unlockCards: cards, onQr: wrongCard.onQr })
      const failed = reader.certificate().catch(error => error)
      expect(await wrongCard.answered).toBe('no-matching-card')
      const error = await failed
      expect(error).toBeInstanceOf(MyNumberCardReaderError)
      expect((error as MyNumberCardReaderError).code).toBe('NOT_JPKI')
      expect(other.signed).toHaveLength(0)
    })
  }, 30_000)

  it('passes a wrong PIN on the phone back with the tries left', async () => {
    await withRelay(async origin => {
      const vault = await realVault()
      const locked = await card(2)
      const phone = phoneAnswers(locked)
      const reader = phoneCardReader({ relayUrl: origin, onQr: phone.onQr })
      const failed = reader.sign(myNumberCardMessage(vault.target, randomBytes(32)), '').catch(error => error)
      await expect(phone.answered).rejects.toThrow('PIN_WRONG:2')
      const error = await failed as MyNumberCardReaderError
      expect(error.code).toBe('PIN_WRONG')
      expect(error.triesLeft).toBe(2)
    })
  }, 30_000)

  it('makes the phone refuse to sign anything that is not a KagiHub challenge', async () => {
    await withRelay(async origin => {
      const key = randomBytes(32)
      const created = await fetch(`${origin}/api/card-boxes`, {
        method: 'POST', headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ access: await cardBoxAccessToken(key), request: await sealCardBox(key, 'request', { v: 1, cards: [{ publicKey: null, message: toBase64Url(new TextEncoder().encode('マイナポータルにログイン')) }] }) }),
      })
      const box = await created.json() as { id: string }
      const phoneCard = await card()
      await expect(answerCardBoxAsPhone(cardBoxQrText({ relay: origin, id: box.id, key }), phoneCard)).rejects.toThrow('鍵ハブの文ではありません')
      expect(phoneCard.signed).toHaveLength(0)
    })
  }, 30_000)

  it('keeps the box to whoever holds the QR key and gives the answer to the PC once', async () => {
    await withRelay(async origin => {
      const key = randomBytes(32)
      const access = await cardBoxAccessToken(key)
      const created = await fetch(`${origin}/api/card-boxes`, {
        method: 'POST', headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ access, request: await sealCardBox(key, 'request', { v: 1, cards: [] }) }),
      })
      expect(created.status).toBe(201)
      const box = await created.json() as { id: string; ownerToken: string }
      const answerUrl = `${origin}/api/card-boxes/${box.id}/answer`
      expect((await fetch(`${origin}/api/card-boxes/${box.id}`, { headers: { 'x-access-token': toBase64Url(randomBytes(32)) } })).status).toBe(403)
      expect((await fetch(`${origin}/api/card-boxes/${box.id}`, { headers: { 'x-access-token': access } })).status).toBe(200)
      expect((await fetch(answerUrl, { headers: { 'x-owner-token': box.ownerToken } })).status).toBe(204)
      const sealed = JSON.stringify(await sealCardBox(key, 'answer', { v: 1, error: 'NO_CARD' }))
      const put = (token: string) => fetch(answerUrl, { method: 'PUT', headers: { 'content-type': 'application/json', 'x-access-token': token }, body: sealed })
      expect((await put(toBase64Url(randomBytes(32)))).status).toBe(403)
      expect((await put(access)).status).toBe(204)
      expect((await put(access)).status).toBe(409)
      // The access token (the phone's) cannot take the answer; only the owner token the PC got can, and only once.
      expect((await fetch(answerUrl, { headers: { 'x-owner-token': access } })).status).toBe(403)
      expect((await fetch(answerUrl, { headers: { 'x-owner-token': box.ownerToken } })).status).toBe(200)
      expect((await fetch(answerUrl, { headers: { 'x-owner-token': box.ownerToken } })).status).toBe(404)
    })
  })

  it('reads back the QR it writes and refuses others', () => {
    const key = randomBytes(32)
    const text = cardBoxQrText({ relay: 'https://share.example.test', id: 'A'.repeat(22), key })
    expect(parseCardBoxQr(text)).toEqual({ relay: 'https://share.example.test', id: 'A'.repeat(22), key })
    expect(() => parseCardBoxQr(cardBoxQrText({ relay: 'http://share.example.test', id: 'A'.repeat(22), key }))).toThrow('https')
    expect(() => parseCardBoxQr('otpauth://totp/x')).toThrow('QR ではありません')
    expect(() => parseCardBoxQr(text.replace(/k=[^&]+/u, 'k=AAAA'))).toThrow('QR ではありません')
  })
})

describe('how long the PC waits for the phone', () => {
  it('follows the relay, but never waits longer than a card box lives', () => {
    const now = Date.now()
    expect(cardBoxDeadline(new Date(now + 60_000).toISOString(), now)).toBe(now + 60_000)
    expect(cardBoxDeadline('2999-01-01T00:00:00.000Z', now)).toBe(now + 180_000)
  })
})
