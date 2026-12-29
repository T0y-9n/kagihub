// Share-link relay for Key-Vault (Bitwarden Send / 1Password share links / Proton Pass secure links).
// Node standard library only. It keeps ciphertext, its lifetime and the views left — never the key
// (that lives after the # of the link and is not sent by browsers), the passphrase or any plaintext.
// Shares are held in memory: a restart forgets every link, which is the safe direction.
import { createHash, randomBytes, timingSafeEqual } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { createServer } from 'node:http'
import { isIPv6 } from 'node:net'
import { createRequire } from 'node:module'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { createCardBoxes } from './card-box.mjs'

const here = dirname(fileURLToPath(import.meta.url))
const publicDir = join(here, 'public')

export const LIFETIMES_SECONDS = Object.freeze([3600, 86400, 604800])
export const VIEW_COUNTS = Object.freeze([1, 5, 10])
const ID = /^[A-Za-z0-9_-]{22}$/u
const B64U = /^[A-Za-z0-9_-]+$/u
const SHARE_COOLDOWN_MS = 60_000

const RECEIVER_CSP = [
  "default-src 'none'",
  "script-src 'self' 'wasm-unsafe-eval'",
  "style-src 'self'",
  "connect-src 'self'",
  "img-src 'none'",
  "base-uri 'none'",
  "form-action 'none'",
  "frame-ancestors 'none'",
].join('; ')

const COMMON_HEADERS = {
  'cache-control': 'no-store',
  'referrer-policy': 'no-referrer',
  'x-content-type-options': 'nosniff',
  'cross-origin-opener-policy': 'same-origin',
  'cross-origin-resource-policy': 'same-origin',
}

/** The hash-wasm Argon2id build the receiver page needs, taken from the installed package. */
function defaultArgon2Path() {
  const require = createRequire(import.meta.url)
  return join(dirname(require.resolve('hash-wasm/package.json')), 'dist', 'argon2.umd.min.js')
}

function decodedLength(value) {
  return Buffer.from(value, 'base64url').length
}

const sha256 = value => createHash('sha256').update(value).digest()

function sameDigest(token, digest) {
  if (typeof token !== 'string' || !B64U.test(token) || token.length > 128) return false
  return timingSafeEqual(sha256(token), digest)
}

/** The sender a limit counts: one IPv4 address, or a whole IPv6 /64, inside which a sender can change address freely. */
function senderOf(address) {
  const plain = address.replace(/^::ffff:(?=[\d.]+$)/iu, '')
  if (!isIPv6(plain)) return plain
  const [head, tail = ''] = plain.split('%')[0].toLowerCase().split('::')
  const groups = part => part === '' ? [] : part.split(':')
  const left = groups(head)
  const zeros = plain.includes('::') ? 8 - left.length - groups(tail).length : 0
  return [...left, ...new Array(Math.max(zeros, 0)).fill('0'), ...groups(tail)].slice(0, 4).map(group => Number.parseInt(group, 16).toString(16)).join(':')
}

/** Counts requests per sender in fixed windows; `wait` returns 0 or the milliseconds until the next window. */
function createLimit({ windowMs, max }, now) {
  /** sender -> { start, count } */
  const hits = new Map()
  return {
    wait(sender) {
      const at = now()
      const hit = hits.get(sender)
      if (!hit || at - hit.start >= windowMs) { hits.set(sender, { start: at, count: 1 }); return 0 }
      hit.count += 1
      return hit.count > max ? hit.start + windowMs - at : 0
    },
    sweep() { const at = now(); for (const [sender, hit] of hits) if (at - hit.start >= windowMs) hits.delete(sender) },
  }
}

/** Checks a creation body; returns an error word or null. */
function invalidShare(body, maxCiphertextBytes) {
  if (!body || typeof body !== 'object' || body.v !== 1) return 'version'
  if (typeof body.iv !== 'string' || !B64U.test(body.iv) || decodedLength(body.iv) !== 12) return 'iv'
  if (typeof body.ct !== 'string' || !B64U.test(body.ct) || decodedLength(body.ct) < 17) return 'ciphertext'
  if (decodedLength(body.ct) > maxCiphertextBytes) return 'too-large'
  if (typeof body.access !== 'string' || !B64U.test(body.access) || decodedLength(body.access) !== 32) return 'access'
  if (!LIFETIMES_SECONDS.includes(body.expiresIn)) return 'lifetime'
  if (!VIEW_COUNTS.includes(body.maxViews)) return 'views'
  if (body.kdf !== null) {
    const kdf = body.kdf
    if (!kdf || kdf.alg !== 'argon2id' || typeof kdf.salt !== 'string' || !B64U.test(kdf.salt) || decodedLength(kdf.salt) !== 16) return 'kdf'
    for (const name of ['m', 't', 'p']) if (!Number.isSafeInteger(kdf[name]) || kdf[name] < 1) return 'kdf'
  }
  return null
}

/**
 * @param {{ now?: () => number, maxCiphertextBytes?: number, maxShares?: number, maxFailedOpens?: number,
 *   maxTotalBytes?: number, cardBoxes?: boolean, maxCardBoxes?: number,
 *   rateLimit?: { windowMs: number, max: number }, createLimit?: { windowMs: number, max: number }, trustProxy?: boolean, argon2Path?: string }} [options]
 */
export function createShareRelay(options = {}) {
  const now = options.now ?? Date.now
  const maxCiphertextBytes = options.maxCiphertextBytes ?? 64 * 1024
  const maxBodyBytes = Math.ceil(maxCiphertextBytes * 4 / 3) + 4096
  const maxShares = options.maxShares ?? 10_000
  const maxFailedOpens = options.maxFailedOpens ?? 10
  // Memory is the only store, so what it may hold is counted in bytes as well as in links.
  const maxTotalBytes = options.maxTotalBytes ?? 512 * 1024 * 1024
  const requestLimit = createLimit(options.rateLimit ?? { windowMs: SHARE_COOLDOWN_MS, max: 60 }, now)
  // 30 an hour for the longest lifetime stays under both totals, so one sender cannot fill the relay alone.
  const createLimiter = createLimit(options.createLimit ?? { windowMs: 3_600_000, max: 30 }, now)
  const assets = new Map([
    ['/r/receiver.js', { type: 'text/javascript; charset=utf-8', body: readFileSync(join(publicDir, 'receiver.js')) }],
    ['/r/receiver-text.js', { type: 'text/javascript; charset=utf-8', body: readFileSync(join(publicDir, 'receiver-text.js')) }],
    ['/r/share-format.js', { type: 'text/javascript; charset=utf-8', body: readFileSync(join(publicDir, 'share-format.js')) }],
    ['/r/receiver.css', { type: 'text/css; charset=utf-8', body: readFileSync(join(publicDir, 'receiver.css')) }],
    ['/r/argon2.js', { type: 'text/javascript; charset=utf-8', body: readFileSync(options.argon2Path ?? defaultArgon2Path()) }],
  ])
  const page = readFileSync(join(publicDir, 'receiver.html'))

  /** id -> { iv, ct, kdf, access: digest, revoke: digest, expiresAt, remaining, failed, failureWindowEndsAt, pausedUntil } */
  const shares = new Map()
  let totalBytes = 0
  const drop = id => {
    const share = shares.get(id)
    if (share && shares.delete(id)) totalBytes -= share.ct.length
  }

  const live = id => {
    const share = shares.get(id)
    if (!share) return null
    if (share.expiresAt <= now() || share.remaining <= 0) { drop(id); return null }
    return share
  }
  /** My Number card boxes for reading the card with an iPhone (card-box.mjs). */
  const cardBoxes = options.cardBoxes === false ? null : createCardBoxes({ now, maxBoxes: options.maxCardBoxes })
  const sweep = () => {
    cardBoxes?.sweep()
    const at = now()
    for (const [id, share] of shares) if (share.expiresAt <= at || share.remaining <= 0) drop(id)
    requestLimit.sweep()
    createLimiter.sweep()
  }
  const sweeper = setInterval(sweep, 60_000)
  sweeper.unref()

  let undeclaredFrontReported = false
  const senderOfRequest = request => {
    // A front that appends leaves what the sender wrote on the left; only the last entry is the front's own.
    const header = String(request.headers['x-forwarded-for'] ?? '')
    if (header && !options.trustProxy && !undeclaredFrontReported) {
      undeclaredFrontReported = true
      console.warn('share relay: a request carried X-Forwarded-For but TRUST_PROXY is not set. Behind a front, everyone then shares one limit; set it to 1 if that front is yours.')
    }
    const forwarded = options.trustProxy ? header.split(',').at(-1).trim() : ''
    return senderOf(forwarded || request.socket.remoteAddress || 'unknown')
  }

  const send = (response, status, body, headers = {}) => {
    const json = body === undefined ? undefined : JSON.stringify(body)
    response.writeHead(status, {
      ...COMMON_HEADERS,
      'access-control-allow-origin': '*',
      ...(json === undefined ? {} : { 'content-type': 'application/json; charset=utf-8' }),
      ...headers,
    })
    response.end(json)
  }

  const sendRateLimit = (response, body, remainingMs) => {
    send(response, 429, body, {
      'retry-after': String(Math.ceil(remainingMs / 1000)),
      'access-control-expose-headers': 'Retry-After',
    })
  }

  const tooLarge = () => Object.assign(new Error('too large'), { status: 413 })
  const readBody = request => new Promise((resolve, reject) => {
    const chunks = []
    let size = 0
    request.on('data', chunk => {
      size += chunk.length
      // Read a little past the limit without keeping it, so the sender gets the 413 and not a cut connection.
      if (size > maxBodyBytes * 4) { reject(tooLarge()); request.destroy(); return }
      if (size > maxBodyBytes) chunks.length = 0
      else chunks.push(chunk)
    })
    request.on('end', () => { if (size > maxBodyBytes) reject(tooLarge()); else resolve(Buffer.concat(chunks).toString('utf8')) })
    request.on('error', reject)
  })

  const handle = async (request, response) => {
    const url = new URL(request.url ?? '/', 'http://relay.invalid')
    const path = url.pathname
    if (request.method === 'GET' && /^\/s\/[A-Za-z0-9_-]{22}$/u.test(path)) {
      response.writeHead(200, { ...COMMON_HEADERS, 'content-type': 'text/html; charset=utf-8', 'content-security-policy': RECEIVER_CSP, 'x-frame-options': 'DENY' })
      response.end(page)
      return
    }
    const asset = request.method === 'GET' ? assets.get(path) : undefined
    if (asset) { response.writeHead(200, { ...COMMON_HEADERS, 'content-type': asset.type, 'cache-control': 'no-cache' }); response.end(asset.body); return }
    const cardBoxPath = cardBoxes !== null && (path === '/api/card-boxes' || path.startsWith('/api/card-boxes/'))
    if (!path.startsWith('/api/shares') && !cardBoxPath) { send(response, 404, { error: 'not-found' }); return }

    if (request.method === 'OPTIONS') {
      send(response, 204, undefined, {
        'access-control-allow-methods': 'GET, POST, PUT, DELETE',
        'access-control-allow-headers': 'content-type, x-revoke-token, x-access-token, x-owner-token',
        'access-control-max-age': '600',
      })
      return
    }
    const sender = senderOfRequest(request)
    // The PC asks once a second for the answer; counting that would leave nothing for the phone behind the same address.
    const addressWait = cardBoxPath && cardBoxes.isOwnerWaiting(request, path) ? 0 : requestLimit.wait(sender)
    if (addressWait > 0) { sendRateLimit(response, { error: 'rate-limited' }, addressWait); return }
    if (cardBoxPath) {
      await cardBoxes.handle(request, path, () => readBody(request), (status, body) => send(response, status, body))
      return
    }

    if (path === '/api/shares' && request.method === 'POST') {
      let body
      try { body = JSON.parse(await readBody(request)) } catch (error) {
        send(response, error?.status ?? 400, { error: error?.status === 413 ? 'too-large' : 'json' }); return
      }
      const invalid = invalidShare(body, maxCiphertextBytes)
      if (invalid) { send(response, invalid === 'too-large' ? 413 : 400, { error: invalid }); return }
      const createWait = createLimiter.wait(sender)
      if (createWait > 0) { sendRateLimit(response, { error: 'rate-limited' }, createWait); return }
      sweep()
      if (shares.size >= maxShares || totalBytes + body.ct.length > maxTotalBytes) { send(response, 503, { error: 'full' }); return }
      const id = randomBytes(16).toString('base64url')
      const revokeToken = randomBytes(32).toString('base64url')
      const expiresAt = now() + body.expiresIn * 1000
      shares.set(id, {
        iv: body.iv, ct: body.ct, kdf: body.kdf, access: sha256(body.access), revoke: sha256(revokeToken),
        expiresAt, remaining: body.maxViews, failed: 0, failureWindowEndsAt: 0, pausedUntil: 0,
      })
      totalBytes += body.ct.length
      send(response, 201, { id, revokeToken, expiresAt: new Date(expiresAt).toISOString() })
      return
    }

    const match = /^\/api\/shares\/([A-Za-z0-9_-]{22})(\/meta|\/status)?$/u.exec(path)
    if (!match || !ID.test(match[1])) { send(response, 404, { error: 'not-found' }); return }
    const [, id, tail] = match
    const share = live(id)
    if (!share) { send(response, 404, { error: 'gone' }); return }

    const receiving = request.method === 'GET' && (!tail || tail === '/meta')
    const at = now()
    if (receiving && share.pausedUntil > at) {
      const body = { error: 'share-paused' }
      if (tail === '/meta') body.needsPassphrase = Boolean(share.kdf)
      sendRateLimit(response, body, share.pausedUntil - at)
      return
    }
    if (tail === '/meta' && request.method === 'GET') {
      send(response, 200, { kdf: share.kdf, expiresAt: new Date(share.expiresAt).toISOString() })
      return
    }
    if (tail === '/status' && request.method === 'GET') {
      if (!sameDigest(request.headers['x-revoke-token'], share.revoke)) { send(response, 404, { error: 'gone' }); return }
      send(response, 200, { remaining: share.remaining, expiresAt: new Date(share.expiresAt).toISOString() })
      return
    }
    if (!tail && request.method === 'DELETE') {
      if (!sameDigest(request.headers['x-revoke-token'], share.revoke)) { send(response, 404, { error: 'gone' }); return }
      drop(id)
      send(response, 204)
      return
    }
    if (!tail && request.method === 'GET') {
      // The access token is derived from the link key (and the passphrase): a wrong one does not use a view.
      if (!sameDigest(request.headers['x-access-token'], share.access)) {
        if (share.failureWindowEndsAt <= at) {
          share.failed = 0
          share.failureWindowEndsAt = at + SHARE_COOLDOWN_MS
        }
        share.failed += 1
        if (share.failed >= maxFailedOpens) {
          share.pausedUntil = at + SHARE_COOLDOWN_MS
          sendRateLimit(response, { error: 'share-paused' }, SHARE_COOLDOWN_MS)
          return
        }
        send(response, 403, { error: 'denied' })
        return
      }
      share.remaining -= 1
      const remaining = share.remaining
      if (remaining <= 0) drop(id)
      send(response, 200, { v: 1, iv: share.iv, ct: share.ct, kdf: share.kdf, remaining })
      return
    }
    send(response, 405, { error: 'method' })
  }

  const server = createServer((request, response) => {
    handle(request, response).catch(() => { if (!response.headersSent) send(response, 500, { error: 'internal' }); else response.destroy() })
  })
  server.headersTimeout = 10_000
  server.requestTimeout = 15_000

  return {
    /** Starts listening; resolves with the port actually bound. */
    listen(port = 0, host = '127.0.0.1') {
      return new Promise((resolve, reject) => {
        server.once('error', reject)
        server.listen(port, host, () => { server.off('error', reject); resolve(server.address().port) })
      })
    },
    close() {
      clearInterval(sweeper)
      server.closeAllConnections?.()
      return new Promise(resolve => server.close(() => resolve()))
    },
  }
}
