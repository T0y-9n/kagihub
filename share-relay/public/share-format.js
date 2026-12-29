// Share-link format v1 and the opening code. Imported by the receiver page (receiver.js) and by the vault
// (src/features/sharing/shareLink.ts), so sealing and opening cannot drift apart.
// Format v1:
//   link        = <relay>/s/<id>#<32-byte key, base64url>  — the key after # is never sent to the relay
//   ikm         = key || Argon2id(passphrase, salt)         — the second half only when a passphrase is set
//   access      = HKDF-SHA256(ikm, salt "key-vault share v1", info "access")   — sent to open; wrong = no view used
//   content key = HKDF-SHA256(ikm, salt "key-vault share v1", info "content")  — AES-256-GCM, AAD = kdf description

const encoder = new TextEncoder()
const SALT = encoder.encode('key-vault share v1')

export class ShareOpenError extends Error {
  /**
   * @param {'gone' | 'denied' | 'broken' | 'rate-limited'} code
   * @param {string} message
   * @param {{ retryAfterSeconds: number, needsPassphrase?: boolean }} [pause]
   */
  constructor(code, message, pause) {
    super(message)
    this.name = 'ShareOpenError'
    this.code = code
    this.pause = pause
  }
}

const toB64u = bytes => {
  let text = ''
  for (const byte of bytes) text += String.fromCharCode(byte)
  return btoa(text).replaceAll('+', '-').replaceAll('/', '_').replace(/=+$/u, '')
}
const fromB64u = value => {
  if (!/^[A-Za-z0-9_-]*$/u.test(value)) throw new ShareOpenError('broken', 'リンクの形が壊れています')
  const text = atob(value.replaceAll('-', '+').replaceAll('_', '/') + '='.repeat((4 - value.length % 4) % 4))
  return Uint8Array.from(text, char => char.charCodeAt(0))
}

/** The AAD binds the ciphertext to how its key was made, so a relay cannot swap the passphrase setting. */
export function shareAad(kdf) {
  return encoder.encode(`key-vault share v1|${kdf ? `argon2id:${kdf.salt}:${kdf.m}:${kdf.t}:${kdf.p}` : 'none'}`)
}

/** Derives the access token and the AES-GCM key from the link key and, when set, the passphrase. */
export async function deriveShareKeys(linkKey, passphrase, kdf, argon2id) {
  let ikm = linkKey
  if (kdf) {
    // A relay could ask for absurd costs; only the range the vault writes is accepted.
    if (kdf.alg !== 'argon2id' || kdf.m < 19 * 1024 || kdf.m > 256 * 1024 || kdf.t < 2 || kdf.t > 10 || kdf.p < 1 || kdf.p > 4) {
      throw new ShareOpenError('broken', '合言葉の設定が読めません')
    }
    const stretched = await argon2id({
      password: passphrase, salt: fromB64u(kdf.salt), iterations: kdf.t, parallelism: kdf.p,
      memorySize: kdf.m, hashLength: 32, outputType: 'binary',
    })
    ikm = new Uint8Array(linkKey.length + stretched.length)
    ikm.set(linkKey)
    ikm.set(stretched, linkKey.length)
  }
  const base = await crypto.subtle.importKey('raw', ikm, 'HKDF', false, ['deriveBits', 'deriveKey'])
  const access = new Uint8Array(await crypto.subtle.deriveBits({ name: 'HKDF', hash: 'SHA-256', salt: SALT, info: encoder.encode('access') }, base, 256))
  const content = await crypto.subtle.deriveKey({ name: 'HKDF', hash: 'SHA-256', salt: SALT, info: encoder.encode('content') }, base,
    { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt'])
  return { access: toB64u(access), content }
}

/** Splits a link into the relay origin, the share id and the key after #. */
export function parseShareLink(link) {
  const url = new URL(link)
  const match = /^\/s\/([A-Za-z0-9_-]{22})$/u.exec(url.pathname)
  if (!match) throw new ShareOpenError('broken', 'リンクの形が壊れています')
  return { origin: url.origin, id: match[1], key: url.hash.slice(1) }
}

async function relayCall(origin, path, init, fetchImpl) {
  const response = await fetchImpl(`${origin}${path}`, { cache: 'no-store', credentials: 'omit', referrerPolicy: 'no-referrer', ...init })
  if (response.status === 404) throw new ShareOpenError('gone', 'このリンクは開けません（期限切れ・使い切り・取り消し済み）')
  if (response.status === 403) throw new ShareOpenError('denied', '鍵か合言葉が違います')
  if (response.status === 429) {
    const seconds = Number(response.headers.get('retry-after'))
    const retryAfterSeconds = Number.isSafeInteger(seconds) && seconds > 0 && seconds <= 60 ? seconds : 60
    const { needsPassphrase } = await response.json().catch(() => null) ?? {}
    throw new ShareOpenError('rate-limited', '試す回数が多すぎます。しばらく待ってください', {
      retryAfterSeconds,
      needsPassphrase: typeof needsPassphrase === 'boolean' ? needsPassphrase : undefined,
    })
  }
  if (!response.ok) throw new ShareOpenError('broken', `置き場が応えません (${response.status})`)
  return response.json()
}

/** Reads whether the link still exists and whether it needs a passphrase; uses no view. */
export async function readShareMeta(link, { fetch: fetchImpl = globalThis.fetch } = {}) {
  const { origin, id } = parseShareLink(link)
  const meta = await relayCall(origin, `/api/shares/${id}/meta`, {}, fetchImpl)
  return { needsPassphrase: Boolean(meta.kdf), kdf: meta.kdf ?? null, expiresAt: meta.expiresAt }
}

/**
 * Opens a share: one view is used only when the key (and passphrase) are right.
 * @returns {Promise<{ title: string, items: { kind: string, label: string, value: string }[], remaining: number }>}
 */
export async function openShareLink(link, { passphrase, argon2id, fetch: fetchImpl = globalThis.fetch, meta } = {}) {
  const { origin, id, key } = parseShareLink(link)
  const linkKey = fromB64u(key)
  if (linkKey.length !== 32) throw new ShareOpenError('broken', 'リンクの # の後ろが欠けています')
  const { kdf } = meta ?? await readShareMeta(link, { fetch: fetchImpl })
  if (kdf && !passphrase) throw new ShareOpenError('denied', '合言葉を入れてください')
  const keys = await deriveShareKeys(linkKey, passphrase ?? '', kdf, argon2id)
  const sealed = await relayCall(origin, `/api/shares/${id}`, { headers: { 'x-access-token': keys.access } }, fetchImpl)
  let plain
  try {
    plain = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: fromB64u(sealed.iv), additionalData: shareAad(sealed.kdf) }, keys.content, fromB64u(sealed.ct))
  } catch {
    throw new ShareOpenError('broken', '中身を復号できません')
  }
  const body = JSON.parse(new TextDecoder().decode(plain))
  if (body?.v !== 1 || !Array.isArray(body.items)) throw new ShareOpenError('broken', '中身の形が読めません')
  return { title: String(body.title ?? ''), items: body.items.map(item => ({ kind: String(item.kind), label: String(item.label), value: String(item.value) })), remaining: sealed.remaining }
}

