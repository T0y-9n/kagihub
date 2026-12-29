import { randomBytes, timingSafeEqual } from 'node:crypto'
import type { BrokerConfig } from './config.js'
import { bodySha256, challengeIssueHeaders, requestProof, responseProof, serverChallengeProof, type BrokerChallenge } from './challenge-auth.js'

const ID = /^[A-Za-z0-9_-]{22,43}$/u
const CHALLENGE_LIMIT = 4096
const RESPONSE_LIMIT = 128 * 1024
export const DEFAULT_BROKER_CALL_TIMEOUT_MS = 2500
export const EXTENDED_BROKER_CALL_TIMEOUT_MS = 10_000
// Registration identifies the peer executable; installation waits for a browser handoff.
const EXTENDED_TIMEOUT_PATHS = new Set(['/v1/apps/register', '/v1/local-mcp/request-install'])

async function fetchLimited(url: string, init: RequestInit, limit: number, timeoutMs = DEFAULT_BROKER_CALL_TIMEOUT_MS): Promise<{ status: number; ok: boolean; headers: Headers; bytes: Buffer }> {
  const controller = new AbortController(); const timer = setTimeout(() => controller.abort(), timeoutMs)
  try {
    const response = await fetch(url, { ...init, signal: controller.signal })
    const declared = response.headers.get('content-length')
    if (declared && (!/^\d+$/u.test(declared) || Number(declared) > limit)) throw new Error('BROKER_RESPONSE_TOO_LARGE')
    if (!response.body) return { status: response.status, ok: response.ok, headers: response.headers, bytes: Buffer.alloc(0) }
    const reader = response.body.getReader(); const chunks: Uint8Array[] = []; let size = 0
    while (true) {
      const next = await reader.read(); if (next.done) break
      size += next.value.length; if (size > limit) { await reader.cancel(); throw new Error('BROKER_RESPONSE_TOO_LARGE') }
      chunks.push(next.value)
    }
    return { status: response.status, ok: response.ok, headers: response.headers, bytes: Buffer.concat(chunks.map((chunk) => Buffer.from(chunk)), size) }
  } finally { clearTimeout(timer) }
}

/** The fixed code for a call that never got an answer, or null when the broker (or something else) did answer. */
export function noAnswerCode(error: unknown): 'BROKER_UNREACHABLE' | 'BROKER_TIMEOUT' | null {
  if (!(error instanceof Error)) return null
  if (error.name === 'AbortError' || error.name === 'TimeoutError') return 'BROKER_TIMEOUT'
  return error instanceof TypeError && error.message === 'fetch failed' ? 'BROKER_UNREACHABLE' : null
}

function proofEquals(left: string, right: string | null): boolean {
  if (!right || !/^[A-Za-z0-9_-]{43}$/u.test(right)) return false
  const a = Buffer.from(left, 'base64url'); const b = Buffer.from(right, 'base64url')
  return a.length === b.length && timingSafeEqual(a, b)
}

// The broker issues challenges that live 10 s; a later expiry than this is refused.
const CHALLENGE_AHEAD_LIMIT_MS = 15_000

/**
 * Names the check a challenge failed, so a refusal in a log says whether the
 * broker answered in another shape or the clocks disagreed, and by how much
 * (CR-BUG-0176: the daemon logged a bare INVALID_BROKER_CHALLENGE three times).
 */
function challengeDefect(item: Record<string, unknown>, clientNonce: string, now: number): string | null {
  const keys = Object.keys(item).length
  if (keys !== 7) return `${keys} keys`
  if (item.version !== 1) return 'version'
  if (item.clientKind !== 'local') return 'clientKind'
  if (typeof item.bootId !== 'string' || !ID.test(item.bootId)) return 'bootId'
  if (typeof item.challengeNonce !== 'string' || !ID.test(item.challengeNonce)) return 'challengeNonce'
  if (item.clientNonce !== clientNonce) return 'clientNonce'
  if (typeof item.expiresAt !== 'number' || !Number.isSafeInteger(item.expiresAt)) return 'expiresAt'
  if (item.expiresAt <= now) return `expired ${now - item.expiresAt} ms ago`
  if (item.expiresAt > now + CHALLENGE_AHEAD_LIMIT_MS) return `expires ${item.expiresAt - now} ms ahead (limit ${CHALLENGE_AHEAD_LIMIT_MS})`
  if (typeof item.serverProof !== 'string') return 'serverProof'
  return null
}

export function parseChallenge(value: unknown, clientNonce: string, token: Buffer, now = Date.now()): BrokerChallenge {
  if (!value || typeof value !== 'object' || Array.isArray(value)) throw new Error('INVALID_BROKER_CHALLENGE: not an object')
  const item = value as Record<string, unknown>
  const defect = challengeDefect(item, clientNonce, now)
  if (defect !== null) throw new Error(`INVALID_BROKER_CHALLENGE: ${defect}`)
  const challenge: BrokerChallenge = { version: 1, clientKind: 'local', bootId: item.bootId as string, challengeNonce: item.challengeNonce as string, clientNonce, expiresAt: item.expiresAt as number }
  if (!proofEquals(serverChallengeProof(token, challenge), item.serverProof as string)) throw new Error('BROKER_IDENTITY_MISMATCH')
  return challenge
}

/**
 * Passing `appId` calls as a paired app: the challenge is fetched with `&app=<appId>` and the request
 * carries `X-KV-App-Id`. Put that app's token in `config.token` (it is 32 bytes of base64url like the
 * broker token, so nothing but the key changes).
 */
export async function authenticatedBrokerCall(config: BrokerConfig, path: string, method = 'GET', bodyText = '', origin?: string, appId?: string, timeoutMs?: number): Promise<{ status: number; ok: boolean; bodyText: string }> {
  if (!path.startsWith('/') || path.includes('#')) throw new Error('INVALID_BROKER_PATH')
  if (appId !== undefined && !/^[a-z0-9][a-z0-9-]{0,63}$/u.test(appId)) throw new Error('INVALID_BROKER_APP_ID')
  const base = `http://127.0.0.1:${config.port}`
  const clientNonce = randomBytes(24).toString('base64url')
  const appQuery = appId === undefined ? '' : `&app=${encodeURIComponent(appId)}`
  const challengeResponse = await fetchLimited(`${base}/v1/auth/challenge?client=local&clientNonce=${encodeURIComponent(clientNonce)}${appQuery}`, {
    redirect: 'error',
    cache: 'no-store',
    headers: {
      Accept: 'application/json',
      ...challengeIssueHeaders(config.token, 'local', appId ? `local-app:${appId}` : 'local-process', clientNonce),
      ...(origin ? { Origin: origin } : {}),
    },
  }, CHALLENGE_LIMIT)
  const challengeText = challengeResponse.bytes.toString('utf8')
  if (!challengeResponse.ok) throw new Error(`BROKER_CHALLENGE_HTTP_${challengeResponse.status}`)
  const challenge = parseChallenge(JSON.parse(challengeText) as unknown, clientNonce, config.token)
  const body = Buffer.from(bodyText, 'utf8'); const hash = bodySha256(body)
  const response = await fetchLimited(`${base}${path}`, {
    method, redirect: 'error', cache: 'no-store', headers: {
      Accept: 'application/json', ...(origin ? { Origin: origin } : {}), ...(body.length ? { 'Content-Type': 'application/json' } : {}),
      ...(appId === undefined ? {} : { 'X-KV-App-Id': appId }),
      'X-KV-Auth-Version': '1', 'X-KV-Boot-Id': challenge.bootId, 'X-KV-Challenge': challenge.challengeNonce,
      'X-KV-Client-Nonce': challenge.clientNonce, 'X-KV-Expires-At': String(challenge.expiresAt), 'X-KV-Body-SHA256': hash,
      'X-KV-Signature': requestProof(config.token, challenge, method, path, hash),
    }, ...(body.length ? { body } : {}),
  }, RESPONSE_LIMIT, timeoutMs ?? (EXTENDED_TIMEOUT_PATHS.has(path) ? EXTENDED_BROKER_CALL_TIMEOUT_MS : DEFAULT_BROKER_CALL_TIMEOUT_MS))
  const responseBytes = response.bytes; const responseHash = bodySha256(responseBytes)
  if (!proofEquals(responseProof(config.token, challenge, response.status, responseHash), response.headers.get('x-kv-response-proof'))) {
    throw new Error('BROKER_RESPONSE_IDENTITY_MISMATCH')
  }
  return { status: response.status, ok: response.ok, bodyText: responseBytes.toString('utf8') }
}
