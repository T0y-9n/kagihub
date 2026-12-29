import { readRelayTicket } from '../sharing/relayAnswer.ts'
import { fromBase64Url, randomBytes, toBase64Url, utf8 } from '../../core'
import type { LocalVaultUnlockTarget } from '../../storage/vaultPersistence'
import {
  MY_NUMBER_CARD_CHALLENGE_PREFIX,
  myNumberCardMessage,
  myNumberCardReaderErrorFromCode,
  MyNumberCardReaderError,
  type MyNumberCardReader,
  type MyNumberCardRecordV1,
} from './myNumberCardUnlock'
import { t } from '../../i18n/translate.ts'

/**
 * Reading the My Number card with an iPhone, for a PC without a card reader.
 *
 * The PC opens a box on the share relay (share-relay/card-box.mjs) and shows a QR with the relay, the box id and a
 * 32-byte key K. The phone proves it knows K, reads the request, asks for the PIN on the phone, reads the card over
 * NFC, signs the requested Key Vault message with the user-authentication key, and leaves the encrypted answer. The
 * relay never sees K, the PIN, the message in clear, the certificate or the signature.
 *
 * Wire format (the iPhone app follows the same; ios/contract keeps a fixture both sides read):
 *   QR        keyvault-card:1?r=<relay origin, encoded>&i=<box id>&k=<K, base64url>
 *   keys      HKDF-SHA-256(K, salt = empty, info = "key-vault-card-box-{access,request,answer}-v1"), 32 bytes each
 *   access    base64url of the access key bytes (the relay stores only its SHA-256)
 *   sealed    { v: 1, iv: 12 bytes, ct: AES-256-GCM(key, iv, aad = "key-vault-card-box-{request,answer}-v1", json) }
 *   request   { v: 1, cards: [{ publicKey: SPKI base64url | null, message: base64url }] }
 *             publicKey null = any card (registering a new one); otherwise the card whose certificate holds that SPKI.
 *   answer    { v: 1, message, certificate, signature } (base64url) or { v: 1, error: "PIN_WRONG:2" | "NO_CARD" | ... }
 */

export const CARD_BOX_QR_PREFIX = 'keyvault-card:1?'
const INFO = { access: 'key-vault-card-box-access-v1', request: 'key-vault-card-box-request-v1', answer: 'key-vault-card-box-answer-v1' } as const
const B64U = /^[A-Za-z0-9_-]+$/u
const POLL_MS = 1000

export interface CardBoxQr { relay: string; id: string; key: Uint8Array }
export interface CardBoxRequestCard { publicKey: string | null; message: string }
export type CardBoxAnswer =
  | { v: 1; message: string; certificate: string; signature: string }
  | { v: 1; error: string }
interface Sealed { v: 1; iv: string; ct: string }

async function derive(key: Uint8Array, purpose: keyof typeof INFO): Promise<Uint8Array> {
  if (key.length !== 32) throw new Error('Card box key must be 32 bytes')
  const material = await crypto.subtle.importKey('raw', key as BufferSource, 'HKDF', false, ['deriveBits'])
  return new Uint8Array(await crypto.subtle.deriveBits({ name: 'HKDF', hash: 'SHA-256', salt: new Uint8Array(0), info: utf8(INFO[purpose]) as BufferSource }, material, 256))
}

export async function cardBoxAccessToken(key: Uint8Array): Promise<string> {
  return toBase64Url(await derive(key, 'access'))
}

async function aesKey(key: Uint8Array, purpose: 'request' | 'answer'): Promise<CryptoKey> {
  return crypto.subtle.importKey('raw', await derive(key, purpose) as BufferSource, 'AES-GCM', false, ['encrypt', 'decrypt'])
}

export async function sealCardBox(key: Uint8Array, purpose: 'request' | 'answer', value: unknown, iv = randomBytes(12)): Promise<Sealed> {
  const ct = new Uint8Array(await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv: iv as BufferSource, additionalData: utf8(INFO[purpose]) as BufferSource },
    await aesKey(key, purpose),
    utf8(JSON.stringify(value)) as BufferSource,
  ))
  return { v: 1, iv: toBase64Url(iv), ct: toBase64Url(ct) }
}

export async function openCardBox(key: Uint8Array, purpose: 'request' | 'answer', sealed: unknown): Promise<unknown> {
  const value = sealed as Partial<Sealed> | null
  if (!value || value.v !== 1 || typeof value.iv !== 'string' || typeof value.ct !== 'string' || !B64U.test(value.iv) || !B64U.test(value.ct)) {
    throw new Error(t('スマホとのやり取りの形が違います。'))
  }
  try {
    const plain = await crypto.subtle.decrypt(
      { name: 'AES-GCM', iv: fromBase64Url(value.iv) as BufferSource, additionalData: utf8(INFO[purpose]) as BufferSource },
      await aesKey(key, purpose),
      fromBase64Url(value.ct) as BufferSource,
    )
    return JSON.parse(new TextDecoder().decode(plain)) as unknown
  } catch { throw new Error(t('スマホとのやり取りを開けませんでした。')) }
}

export function cardBoxQrText(qr: CardBoxQr): string {
  return `${CARD_BOX_QR_PREFIX}r=${encodeURIComponent(qr.relay)}&i=${qr.id}&k=${toBase64Url(qr.key)}`
}

export function parseCardBoxQr(text: string): CardBoxQr {
  if (!text.startsWith(CARD_BOX_QR_PREFIX)) throw new Error(t('鍵ハブのカード読み取りの QR ではありません。'))
  const params = new URLSearchParams(text.slice(CARD_BOX_QR_PREFIX.length))
  const relay = relayOrigin(params.get('r') ?? '')
  const id = params.get('i') ?? ''
  const key = params.get('k') ?? ''
  if (!/^[A-Za-z0-9_-]{22}$/u.test(id) || !B64U.test(key) || fromBase64Url(key).length !== 32) throw new Error(t('鍵ハブのカード読み取りの QR ではありません。'))
  return { relay, id, key: fromBase64Url(key) }
}

/** The relay is the share-link relay the user set; only https (or http on this machine for tests) is accepted. */
export function relayOrigin(value: string): string {
  let url: URL
  try { url = new URL(value) } catch { throw new Error(t('共有リンクの置き場の URL が正しくありません。')) }
  const local = url.hostname === '127.0.0.1' || url.hostname === 'localhost' || url.hostname === '[::1]'
  if (url.protocol !== 'https:' && !(url.protocol === 'http:' && local)) throw new Error(t('共有リンクの置き場は https の URL にしてください。'))
  return url.origin
}

/** What the phone is asked to sign when unlocking: each card registered here, with the message for its challenge. */
export function phoneUnlockCards(target: LocalVaultUnlockTarget, record: MyNumberCardRecordV1 | null): { publicKey: string; message: Uint8Array }[] {
  if (!record || record.vaultId !== target.vaultId || record.userId !== target.userId) return []
  return record.cards.map(card => ({ publicKey: card.publicKey, message: myNumberCardMessage(target, fromBase64Url(card.challenge)) }))
}

/** The relay keeps a card box for 3 minutes (share-relay/card-box.mjs). */
const CARD_BOX_LIFETIME_MS = 180_000

/** When to stop waiting: the relay's expiry, but never later than a box can live, whatever the relay answered. */
export function cardBoxDeadline(expiresAt: string, now = Date.now()): number {
  return Math.min(Date.parse(expiresAt), now + CARD_BOX_LIFETIME_MS)
}

type Fetch = typeof fetch
const delay = (ms: number, signal?: AbortSignal) => new Promise<void>((resolve, reject) => {
  if (signal?.aborted) { reject(new DOMException('aborted', 'AbortError')); return }
  const timer = setTimeout(() => { signal?.removeEventListener('abort', stop); resolve() }, ms)
  const stop = () => { clearTimeout(timer); reject(new DOMException('aborted', 'AbortError')) }
  signal?.addEventListener('abort', stop, { once: true })
})

/**
 * A card reader whose card is on an iPhone. The box is opened on the first call (so registration and unlock both work):
 * certificate() asks for any of `unlockCards`; sign(message) asks for exactly that message. The PIN is typed on the
 * phone, so the PIN the PC passes in is ignored (pinOnPhone).
 */
export function phoneCardReader(options: {
  relayUrl: string
  unlockCards?: readonly { publicKey: string; message: Uint8Array }[]
  onQr: (text: string, expiresAt: string) => void
  signal?: AbortSignal
  fetch?: Fetch
}): MyNumberCardReader & { pinOnPhone: true } {
  const doFetch: Fetch = options.fetch ?? fetch.bind(globalThis)
  const relay = relayOrigin(options.relayUrl)
  let answer: { message: string; certificate: Uint8Array; signature: Uint8Array } | null = null

  const ask = async (cards: CardBoxRequestCard[]) => {
    if (cards.length === 0 || cards.some(card => !card.message)) throw new Error(t('スマホに読ませるカードがありません。'))
    for (const card of cards) {
      if (!new TextDecoder().decode(fromBase64Url(card.message)).startsWith(MY_NUMBER_CARD_CHALLENGE_PREFIX)) throw new Error(t('鍵ハブの文ではありません。'))
    }
    const key = randomBytes(32)
    const created = await doFetch(`${relay}/api/card-boxes`, {
      method: 'POST', headers: { 'content-type': 'application/json' }, signal: options.signal,
      body: JSON.stringify({ access: await cardBoxAccessToken(key), request: await sealCardBox(key, 'request', { v: 1, cards }) }),
    })
    if (created.status !== 201) throw new Error(t('共有リンクの置き場がスマホとの接続を作れませんでした（{status}）。', { status: created.status }))
    const box = await readRelayTicket(created, 'ownerToken')
    options.onQr(cardBoxQrText({ relay, id: box.id, key }), box.expiresAt)
    const deadline = cardBoxDeadline(box.expiresAt)
    try {
      while (Date.now() < deadline) {
        const waited = await doFetch(`${relay}/api/card-boxes/${box.id}/answer`, { headers: { 'x-owner-token': box.token }, signal: options.signal })
        if (waited.status === 200) {
          const opened = await openCardBox(key, 'answer', await waited.json()) as Partial<CardBoxAnswer> | null
          if (opened && opened.v === 1 && 'error' in opened && typeof opened.error === 'string') throw myNumberCardReaderErrorFromCode(opened.error)
          if (!opened || opened.v !== 1 || !('signature' in opened) || typeof opened.message !== 'string' || typeof opened.certificate !== 'string' || typeof opened.signature !== 'string'
            || !cards.some(card => card.message === opened.message)) {
            throw new MyNumberCardReaderError('CARD_ERROR')
          }
          return { message: opened.message, certificate: fromBase64Url(opened.certificate), signature: fromBase64Url(opened.signature) }
        }
        if (waited.status !== 204) throw new Error(t('スマホとの接続が切れました（{status}）。もう一度 QR を出してください。', { status: waited.status }))
        await delay(POLL_MS, options.signal)
      }
      throw new Error(t('スマホからの答えが 3 分のうちに来ませんでした。もう一度 QR を出してください。'))
    } catch (error) {
      // Leave nothing behind on the relay when the PC gives up (the box is gone already after a 200).
      void doFetch(`${relay}/api/card-boxes/${box.id}`, { method: 'DELETE', headers: { 'x-owner-token': box.token } }).catch(() => {})
      throw error
    }
  }

  return {
    pinOnPhone: true,
    async certificate() {
      answer ??= await ask((options.unlockCards ?? []).map(card => ({ publicKey: card.publicKey, message: toBase64Url(card.message) })))
      return answer.certificate
    },
    async sign(message) {
      const wanted = toBase64Url(message)
      if (!answer || answer.message !== wanted) answer = await ask([{ publicKey: null, message: wanted }])
      const signed = answer
      answer = null
      return { signature: signed.signature, certificate: signed.certificate }
    },
  }
}

/**
 * The phone's side, as the iPhone app does it (ios/App/Native/CardBoxClient.swift). Kept here as the reference the
 * fixture is made from; `card` is whatever reads the card (on the phone, CoreNFC with the PIN typed there).
 */
export async function answerCardBoxAsPhone(qrText: string, card: {
  certificate(): Promise<Uint8Array>
  sign(message: Uint8Array): Promise<Uint8Array>
}, fetchImpl: Fetch = fetch.bind(globalThis)): Promise<'answered' | 'no-matching-card'> {
  const qr = parseCardBoxQr(qrText)
  const access = await cardBoxAccessToken(qr.key)
  const got = await fetchImpl(`${qr.relay}/api/card-boxes/${qr.id}`, { headers: { 'x-access-token': access } })
  if (got.status !== 200) throw new Error(t('スマホから受け取れませんでした（{status}）', { status: got.status }))
  const request = await openCardBox(qr.key, 'request', await got.json()) as { v?: number; cards?: CardBoxRequestCard[] }
  if (request?.v !== 1 || !Array.isArray(request.cards)) throw new Error(t('頼みの形が違います'))
  const put = async (value: CardBoxAnswer) => {
    const sent = await fetchImpl(`${qr.relay}/api/card-boxes/${qr.id}/answer`, {
      method: 'PUT', headers: { 'content-type': 'application/json', 'x-access-token': access }, body: JSON.stringify(await sealCardBox(qr.key, 'answer', value)),
    })
    if (sent.status !== 204) throw new Error(t('答えを置けませんでした（{status}）', { status: sent.status }))
  }
  let certificate: Uint8Array
  try { certificate = await card.certificate() } catch (error) { await put({ v: 1, error: error instanceof Error ? error.message : 'CARD_ERROR' }); throw error }
  const certificateText = toBase64Url(certificate)
  const chosen = request.cards.find(entry => entry.publicKey === null || certificateHolds(certificate, fromBase64Url(entry.publicKey)))
  if (!chosen) { await put({ v: 1, error: 'NOT_JPKI' }); return 'no-matching-card' }
  const message = fromBase64Url(chosen.message)
  // The card's key also logs in to Mynaportal (the government portal): never sign anything that is not a
  // KagiHub challenge.
  if (!new TextDecoder().decode(message).startsWith(MY_NUMBER_CARD_CHALLENGE_PREFIX)) throw new Error(t('鍵ハブの文ではありません'))
  let signature: Uint8Array
  try { signature = await card.sign(message) } catch (error) { await put({ v: 1, error: error instanceof Error ? error.message : 'CARD_ERROR' }); throw error }
  await put({ v: 1, message: chosen.message, certificate: certificateText, signature: toBase64Url(signature) })
  return 'answered'
}

function certificateHolds(certificate: Uint8Array, spki: Uint8Array): boolean {
  if (spki.length === 0 || spki.length > certificate.length) return false
  outer: for (let start = 0; start + spki.length <= certificate.length; start += 1) {
    for (let index = 0; index < spki.length; index += 1) if (certificate[start + index] !== spki[index]) continue outer
    return true
  }
  return false
}
