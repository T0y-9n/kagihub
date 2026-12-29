import { X509Certificate } from 'node:crypto'
import { rootCertificates } from 'node:tls'
import { describe, expect, it } from 'vitest'
import {
  decryptVaultEnvelope,
  deriveUserKek,
  encryptVaultDocument,
  generateSpaceDek,
  randomBytes,
  toBase64Url,
  unwrapSpaceKey,
  wrapSpaceKey,
  type VaultDocument,
  type VaultEnvelope,
} from '../../core'
import {
  MAX_MY_NUMBER_CARDS,
  MyNumberCardMismatchError,
  MyNumberCardNotRegisteredError,
  MyNumberCardReaderError,
  MyNumberCardSignatureError,
  certificatePublicKey,
  myNumberCardMessage,
  myNumberCardReaderErrorFromCode,
  myNumberCardSummaries,
  normalizeMyNumberCardPin,
  openMyNumberCard,
  sealMyNumberCard,
  withMyNumberCard,
  type MyNumberCardRecordV1,
} from './myNumberCardUnlock'

/** A real vault space: passphrase + key file → user KEK (Argon2id) → wrapped space key → encrypted document. */
async function realVault() {
  const vaultId = crypto.randomUUID()
  const userId = crypto.randomUUID()
  const derived = await deriveUserKek(crypto.randomUUID(), randomBytes(32))
  const dek = generateSpaceDek()
  const wrapped = await wrapSpaceKey(dek, derived.key, 'user', userId, vaultId)
  const marker = crypto.randomUUID()
  const document: VaultDocument = {
    schemaVersion: 1, vaultId, spaceId: crypto.randomUUID(), name: marker,
    createdAt: '2026-12-03T00:00:00.000Z', updatedAt: '2026-12-03T00:00:00.000Z',
    entries: [], tombstones: [], changes: [], settings: {},
  }
  const envelope = await encryptVaultDocument(document, dek, [wrapped], derived.kdf)
  dek.fill(0)
  return { target: { vaultId, userId }, userKek: derived.key, envelope, marker }
}

async function openSpace(envelope: VaultEnvelope, userKek: Uint8Array): Promise<VaultDocument> {
  const dek = await unwrapSpaceKey(envelope.wrappedKeys[0]!, userKek, envelope.vaultId)
  try { return await decryptVaultEnvelope(envelope, dek) } finally { dek.fill(0) }
}

/**
 * The card's user-authentication key is RSA-2048 and signs the SHA-256 DigestInfo of a message with PKCS#1 v1.5. WebCrypto's
 * RSASSA-PKCS1-v1_5 over the same message produces exactly those bytes, so a real RSA key stands in for the card.
 */
async function cardKey() {
  const pair = await crypto.subtle.generateKey(
    { name: 'RSASSA-PKCS1-v1_5', modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' },
    true, ['sign', 'verify'],
  )
  const spki = new Uint8Array(await crypto.subtle.exportKey('spki', pair.publicKey))
  const sign = async (message: Uint8Array) => new Uint8Array(await crypto.subtle.sign('RSASSA-PKCS1-v1_5', pair.privateKey, message as BufferSource))
  return { spki, sign }
}

async function sealedFor(vault: Awaited<ReturnType<typeof realVault>>, label = 'マイナンバーカード') {
  const card = await cardKey()
  const challenge = randomBytes(32)
  const signature = await card.sign(myNumberCardMessage(vault.target, challenge))
  const entry = await sealMyNumberCard({
    ...vault.target, label, challenge, publicKey: card.spki, signature, userKek: vault.userKek, createdAt: '2026-12-03T03:00:00.000Z',
  })
  return { entry, card, challenge, signature, record: withMyNumberCard(null, vault.target, entry) }
}

describe('My Number card slot (JPKI user-authentication key)', () => {
  it('opens the real vault with the card signature over its challenge, without the passphrase or the key file', async () => {
    const vault = await realVault()
    const { card, challenge, record } = await sealedFor(vault)
    // Signing the same challenge again gives the same bytes (PKCS#1 v1.5 is deterministic), as a card does on every unlock.
    const again = await card.sign(myNumberCardMessage(vault.target, challenge))
    const opened = await openMyNumberCard(record, vault.target, card.spki, again)
    expect((await openSpace(vault.envelope, opened)).name).toBe(vault.marker)
  })

  it('refuses a signature that the card key did not make before using it as a key', async () => {
    const vault = await realVault()
    const card = await cardKey()
    const challenge = randomBytes(32)
    await expect(sealMyNumberCard({
      ...vault.target, label: 'x', challenge, publicKey: card.spki, signature: randomBytes(256), userKek: vault.userKek, createdAt: '2026-12-03T03:00:00.000Z',
    })).rejects.toBeInstanceOf(MyNumberCardSignatureError)
    const { record } = await sealedFor(vault)
    // Another card (another key pair) is simply not registered here.
    const stranger = await cardKey()
    const strangerSignature = await stranger.sign(myNumberCardMessage(vault.target, randomBytes(32)))
    await expect(openMyNumberCard(record, vault.target, stranger.spki, strangerSignature)).rejects.toBeInstanceOf(MyNumberCardNotRegisteredError)
  })

  it('refuses the registered card when it signed something other than this entry challenge', async () => {
    const vault = await realVault()
    const { card, record } = await sealedFor(vault)
    const wrongChallenge = await card.sign(myNumberCardMessage(vault.target, randomBytes(32)))
    await expect(openMyNumberCard(record, vault.target, card.spki, wrongChallenge)).rejects.toBeInstanceOf(MyNumberCardSignatureError)
  })

  it('binds the challenge to the vault and the user, so a record for another vault does not open', async () => {
    const vault = await realVault()
    const { card, challenge, record } = await sealedFor(vault)
    const signature = await card.sign(myNumberCardMessage(vault.target, challenge))
    await expect(openMyNumberCard(record, { ...vault.target, userId: crypto.randomUUID() }, card.spki, signature)).rejects.toBeInstanceOf(MyNumberCardNotRegisteredError)
    await expect(openMyNumberCard(null, vault.target, card.spki, signature)).rejects.toBeInstanceOf(MyNumberCardNotRegisteredError)
    expect(myNumberCardMessage(vault.target, challenge)).not.toEqual(myNumberCardMessage({ ...vault.target, vaultId: crypto.randomUUID() }, challenge))
  })

  it('detects a tampered wrapped key', async () => {
    const vault = await realVault()
    const { card, challenge, record } = await sealedFor(vault)
    const entry = record.cards[0]!
    const flipped = entry.wrappedKey.slice(0, 10) + (entry.wrappedKey[10] === 'A' ? 'B' : 'A') + entry.wrappedKey.slice(11)
    const signature = await card.sign(myNumberCardMessage(vault.target, challenge))
    await expect(openMyNumberCard({ ...record, cards: [{ ...entry, wrappedKey: flipped }] }, vault.target, card.spki, signature)).rejects.toBeInstanceOf(MyNumberCardMismatchError)
  })

  it('stores neither the user KEK nor the signature, and summaries carry no secret material', async () => {
    const vault = await realVault()
    const { signature, record } = await sealedFor(vault)
    const stored = JSON.stringify(record)
    expect(stored).not.toContain(toBase64Url(vault.userKek))
    expect(stored).not.toContain(toBase64Url(signature).slice(0, 40))
    const summary = JSON.stringify(myNumberCardSummaries(record))
    expect(summary).not.toContain(record.cards[0]!.wrappedKey)
    expect(summary).not.toContain(record.cards[0]!.challenge)
  })

  it('keeps the newest card first, replaces a re-registered card, and caps how many cards one device holds', async () => {
    const vault = await realVault()
    const first = await sealedFor(vault, 'main')
    const second = await sealedFor(vault, 'family')
    const both = withMyNumberCard(first.record, vault.target, second.entry)
    expect(myNumberCardSummaries(both).map(summary => summary.label)).toEqual(['family', 'main'])
    const again = withMyNumberCard(both, vault.target, { ...first.entry, label: 'main renewed' })
    expect(myNumberCardSummaries(again).map(summary => summary.label)).toEqual(['main renewed', 'family'])
    let full: MyNumberCardRecordV1 | null = null
    for (let index = 0; index < MAX_MY_NUMBER_CARDS; index += 1) full = withMyNumberCard(full, vault.target, (await sealedFor(vault, `card ${index}`)).entry)
    const extra = (await sealedFor(vault, 'one too many')).entry
    expect(() => withMyNumberCard(full, vault.target, extra)).toThrow(String(MAX_MY_NUMBER_CARDS))
  })


  it('takes the public key out of a real X.509 certificate', () => {
    const rsaRoots = rootCertificates.map(pem => new X509Certificate(pem)).filter(cert => cert.publicKey.asymmetricKeyType === 'rsa').slice(0, 5)
    expect(rsaRoots.length).toBeGreaterThan(0)
    for (const cert of rsaRoots) {
      const expected = new Uint8Array(cert.publicKey.export({ type: 'spki', format: 'der' }))
      expect(Buffer.from(certificatePublicKey(new Uint8Array(cert.raw))).equals(Buffer.from(expected))).toBe(true)
    }
    expect(() => certificatePublicKey(randomBytes(64))).toThrow()
  })

  it('turns the reader error codes into messages that say what to do, with the tries left', () => {
    const wrong = myNumberCardReaderErrorFromCode('PIN_WRONG:2')
    expect(wrong).toBeInstanceOf(MyNumberCardReaderError)
    expect((wrong as MyNumberCardReaderError).code).toBe('PIN_WRONG')
    expect((wrong as MyNumberCardReaderError).triesLeft).toBe(2)
    expect(wrong.message).toContain('あと 2 回')
    expect(myNumberCardReaderErrorFromCode('PIN_LAST_ATTEMPT')).toMatchObject({ code: 'PIN_LAST_ATTEMPT' })
    expect((myNumberCardReaderErrorFromCode('PIN_LOCKED') as MyNumberCardReaderError).code).toBe('PIN_LOCKED')
    expect((myNumberCardReaderErrorFromCode('NO_READER') as MyNumberCardReaderError).code).toBe('NO_READER')
    const card = myNumberCardReaderErrorFromCode('CARD_ERROR:6A82') as MyNumberCardReaderError
    expect(card.code).toBe('CARD_ERROR')
    expect(card.message).toContain('6A82')
    // Anything the reader did not promise is reported as a card error, not passed through as text.
    expect((myNumberCardReaderErrorFromCode('<script>') as MyNumberCardReaderError).code).toBe('CARD_ERROR')
    expect((myNumberCardReaderErrorFromCode(undefined) as MyNumberCardReaderError).code).toBe('CARD_ERROR')
  })

  it('accepts only the 4-digit card PIN', () => {
    expect(normalizeMyNumberCardPin('1234')).toBe('1234')
    expect(normalizeMyNumberCardPin(' １２３４ ')).toBe('1234')
    expect(() => normalizeMyNumberCardPin('123')).toThrow()
    expect(() => normalizeMyNumberCardPin('12345')).toThrow()
    expect(() => normalizeMyNumberCardPin('12a4')).toThrow()
  })
})
