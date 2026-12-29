// Card boxes: lets an iPhone read the My Number card for a PC that has no card reader.
// The PC puts an encrypted request (which challenge each registered card is to sign) in a box and
// shows a QR with the box id and a 32-byte key K. The phone proves it knows K (an access token
// derived from K), reads the request, signs with the card over NFC (the PIN is typed on the phone),
// and leaves an encrypted answer that only the PC, holding the owner token, can take — once.
// The relay keeps only ciphertext and digests of the tokens; K never reaches it. Boxes live in
// memory for three minutes: a restart forgets them, which is the safe direction.
import { createHash, randomBytes, timingSafeEqual } from 'node:crypto'

export const CARD_BOX_LIFETIME_MS = 180_000
const ID = /^[A-Za-z0-9_-]{22}$/u
const B64U = /^[A-Za-z0-9_-]+$/u
const MAX_CIPHERTEXT_BYTES = 16 * 1024
const MAX_FAILED = 10

const sha256 = value => createHash('sha256').update(value).digest()
const decodedLength = value => Buffer.from(value, 'base64url').length

function sameDigest(token, digest) {
  if (typeof token !== 'string' || !B64U.test(token) || token.length > 128) return false
  return timingSafeEqual(sha256(token), digest)
}

/** { v: 1, iv, ct } with a 12-byte iv and an AES-GCM ciphertext; returns an error word or null. */
function invalidSealed(body) {
  if (!body || typeof body !== 'object' || body.v !== 1) return 'version'
  if (typeof body.iv !== 'string' || !B64U.test(body.iv) || decodedLength(body.iv) !== 12) return 'iv'
  if (typeof body.ct !== 'string' || !B64U.test(body.ct) || decodedLength(body.ct) < 17) return 'ciphertext'
  if (decodedLength(body.ct) > MAX_CIPHERTEXT_BYTES) return 'too-large'
  return null
}

/**
 * @param {{ now: () => number, maxBoxes?: number }} options
 * @returns {{ handle: (request: import('node:http').IncomingMessage, path: string, body: () => Promise<string>,
 *   send: (status: number, body?: unknown) => void) => Promise<boolean>,
 *   isOwnerWaiting: (request: import('node:http').IncomingMessage, path: string) => boolean, sweep: () => void, size: () => number }}
 */
export function createCardBoxes({ now, maxBoxes = 1000 }) {
  /** id -> { request: {iv, ct}, answer: {iv, ct} | null, access: digest, owner: digest, expiresAt, failed } */
  const boxes = new Map()

  const live = id => {
    const box = boxes.get(id)
    if (!box) return null
    if (box.expiresAt <= now()) { boxes.delete(id); return null }
    return box
  }
  const sweep = () => { const at = now(); for (const [id, box] of boxes) if (box.expiresAt <= at) boxes.delete(id) }
  const json = async body => { try { return JSON.parse(await body()) } catch (error) { return error?.status === 413 ? 'too-large' : undefined } }
  const denied = (id, box, send) => {
    box.failed += 1
    if (box.failed >= MAX_FAILED) boxes.delete(id)
    send(403, { error: 'denied' })
  }

  /** Handles /api/card-boxes…; returns false when the path is not a card-box path. */
  const handle = async (request, path, body, send) => {
    if (path === '/api/card-boxes' && request.method === 'POST') {
      const parsed = await json(body)
      if (parsed === 'too-large') { send(413, { error: 'too-large' }); return true }
      const invalid = parsed === undefined ? 'json' : invalidSealed(parsed?.request)
      if (invalid) { send(invalid === 'too-large' ? 413 : 400, { error: invalid }); return true }
      if (typeof parsed.access !== 'string' || !B64U.test(parsed.access) || decodedLength(parsed.access) !== 32) { send(400, { error: 'access' }); return true }
      sweep()
      if (boxes.size >= maxBoxes) { send(503, { error: 'full' }); return true }
      const id = randomBytes(16).toString('base64url')
      const ownerToken = randomBytes(32).toString('base64url')
      const expiresAt = now() + CARD_BOX_LIFETIME_MS
      boxes.set(id, {
        request: { iv: parsed.request.iv, ct: parsed.request.ct }, answer: null,
        access: sha256(parsed.access), owner: sha256(ownerToken), expiresAt, failed: 0,
      })
      send(201, { id, ownerToken, expiresAt: new Date(expiresAt).toISOString() })
      return true
    }
    const match = /^\/api\/card-boxes\/([A-Za-z0-9_-]{22})(\/answer)?$/u.exec(path)
    if (!match) return path.startsWith('/api/card-boxes') ? (send(404, { error: 'not-found' }), true) : false
    const [, id, answerPath] = match
    if (!ID.test(id)) { send(404, { error: 'not-found' }); return true }
    const box = live(id)
    if (!box) { send(404, { error: 'gone' }); return true }

    // The phone: read the request, then leave the answer once.
    if (!answerPath && request.method === 'GET') {
      if (!sameDigest(request.headers['x-access-token'], box.access)) { denied(id, box, send); return true }
      send(200, { v: 1, ...box.request, expiresAt: new Date(box.expiresAt).toISOString() })
      return true
    }
    if (answerPath && request.method === 'PUT') {
      if (!sameDigest(request.headers['x-access-token'], box.access)) { denied(id, box, send); return true }
      if (box.answer) { send(409, { error: 'answered' }); return true }
      const parsed = await json(body)
      const invalid = parsed === 'too-large' ? 'too-large' : parsed === undefined ? 'json' : invalidSealed(parsed)
      if (invalid) { send(invalid === 'too-large' ? 413 : 400, { error: invalid }); return true }
      box.answer = { iv: parsed.iv, ct: parsed.ct }
      send(204)
      return true
    }
    // The PC: wait for the answer (204 until there is one), taking it removes the box; or cancel.
    if (answerPath && request.method === 'GET') {
      if (!sameDigest(request.headers['x-owner-token'], box.owner)) { denied(id, box, send); return true }
      if (!box.answer) { send(204); return true }
      boxes.delete(id)
      send(200, { v: 1, ...box.answer })
      return true
    }
    if (!answerPath && request.method === 'DELETE') {
      if (!sameDigest(request.headers['x-owner-token'], box.owner)) { denied(id, box, send); return true }
      boxes.delete(id)
      send(204)
      return true
    }
    send(405, { error: 'method' })
    return true
  }

  /** True for the PC's own wait for an answer that is not there yet. */
  const isOwnerWaiting = (request, path) => {
    const id = request.method === 'GET' ? /^\/api\/card-boxes\/([A-Za-z0-9_-]{22})\/answer$/u.exec(path)?.[1] : undefined
    const box = id === undefined ? null : live(id)
    return box !== null && sameDigest(request.headers['x-owner-token'], box.owner)
  }

  return { handle, isOwnerWaiting, sweep, size: () => boxes.size }
}
