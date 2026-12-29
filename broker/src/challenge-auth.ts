import { createHash, createHmac, randomBytes, timingSafeEqual } from 'node:crypto'

const TTL_MS = 10_000
const MAX_PENDING = 128
const MAX_PENDING_PER_CREDENTIAL = 16
// A CLI delivery can poll every 50 ms. Budget for that rate over a full TTL plus control requests.
const MAX_ISSUES_PER_CREDENTIAL = 256
const MAX_RECENT_ISSUES = 2048
const ID = /^[A-Za-z0-9_-]{22,43}$/u
const HASH = /^[a-f0-9]{64}$/u

export interface BrokerChallenge {
  version: 1
  clientKind: 'extension' | 'local'
  bootId: string
  challengeNonce: string
  clientNonce: string
  expiresAt: number
}

interface StoredChallenge extends BrokerChallenge { context: string; credential?: string }
interface VerifiedIssue { challenge: StoredChallenge; at: number; proofExpiresAt: number }

export function canonicalAuth(fields: Array<string | number>): string {
  return fields.map((field) => {
    const value = String(field)
    return `${Buffer.byteLength(value, 'utf8')}:${value}`
  }).join('')
}

export function bodySha256(body: Uint8Array): string {
  return createHash('sha256').update(body).digest('hex')
}

function proof(token: Buffer, fields: Array<string | number>): string {
  return createHmac('sha256', token).update(canonicalAuth(fields)).digest('base64url')
}

export function serverChallengeProof(token: Buffer, challenge: BrokerChallenge): string {
  return proof(token, [1, 'server-challenge', challenge.clientKind, challenge.bootId, challenge.challengeNonce, challenge.clientNonce, challenge.expiresAt])
}

export function issueProof(token: Buffer, kind: BrokerChallenge['clientKind'], context: string, nonce: string, expiresAt: number): string {
  return proof(token, [1, 'issue-challenge', kind, context, nonce, expiresAt])
}

export function challengeIssueHeaders(token: Buffer, kind: BrokerChallenge['clientKind'], context: string, nonce: string, now = Date.now()): Record<string, string> {
  const expiresAt = now + 8000
  return { 'x-kv-issue-expires-at': String(expiresAt), 'x-kv-issue-proof': issueProof(token, kind, context, nonce, expiresAt) }
}

export function requestProof(token: Buffer, challenge: BrokerChallenge, method: string, path: string, bodyHash: string): string {
  return proof(token, [1, 'request', challenge.clientKind, challenge.bootId, challenge.challengeNonce, challenge.clientNonce, challenge.expiresAt, method.toUpperCase(), path, bodyHash])
}

export function responseProof(token: Buffer, challenge: BrokerChallenge, status: number, bodyHash: string): string {
  return proof(token, [1, 'response', challenge.clientKind, challenge.bootId, challenge.challengeNonce, challenge.clientNonce, challenge.expiresAt, status, bodyHash])
}

function safeProofEqual(expected: string, actual: string): boolean {
  if (!/^[A-Za-z0-9_-]{43}$/u.test(actual)) return false
  const left = Buffer.from(expected, 'base64url'); const right = Buffer.from(actual, 'base64url')
  return left.length === right.length && timingSafeEqual(left, right)
}

export class BrokerChallengeStore {
  readonly bootId = randomBytes(16).toString('base64url')
  private readonly pending = new Map<string, StoredChallenge>()
  private readonly issued = new Map<string, VerifiedIssue>()

  issue(token: Buffer, clientNonce: string, clientKind: 'extension' | 'local', context: string, now = Date.now()): BrokerChallenge & { serverProof: string } {
    if (!ID.test(clientNonce)) throw new Error('INVALID_CLIENT_NONCE')
    this.expire(now)
    return this.answer(token, this.reserve(clientNonce, clientKind, context, now))
  }

  issueVerified(token: Buffer, clientNonce: string, kind: BrokerChallenge['clientKind'], context: string, expiresAt: number, signature: string, now = Date.now(), credentialExists = true): BrokerChallenge & { serverProof: string } {
    if (!ID.test(clientNonce) || !Number.isSafeInteger(expiresAt) || expiresAt <= now || expiresAt > now + TTL_MS
      || !safeProofEqual(issueProof(token, kind, context, clientNonce, expiresAt), signature) || !credentialExists) throw new Error('UNAUTHORIZED')
    this.expire(now)
    const credential = bodySha256(token)
    const key = JSON.stringify([credential, context, clientNonce])
    const previous = this.issued.get(key)
    if (previous) {
      if (!this.pending.has(previous.challenge.challengeNonce)) throw new Error('UNAUTHORIZED')
      return this.answer(token, previous.challenge)
    }
    const outstanding = [...this.pending.values()].filter(item => item.credential === credential).length
    const recent = [...this.issued.values()].filter(item => item.challenge.credential === credential && item.at > now - TTL_MS).length
    if (outstanding >= MAX_PENDING_PER_CREDENTIAL || recent >= MAX_ISSUES_PER_CREDENTIAL || this.issued.size >= MAX_RECENT_ISSUES) {
      throw new Error('CHALLENGE_LIMIT')
    }
    const challenge = this.reserve(clientNonce, kind, context, now, credential)
    this.issued.set(key, { challenge, at: now, proofExpiresAt: expiresAt })
    return this.answer(token, challenge)
  }

  revoke(context: string): void {
    for (const [key, value] of this.pending) if (value.context === context) this.pending.delete(key)
    for (const [key, value] of this.issued) if (value.challenge.context === context) this.issued.delete(key)
  }

  private expire(now: number): void {
    for (const [key, value] of this.pending) if (value.expiresAt <= now) this.pending.delete(key)
    for (const [key, value] of this.issued) if (Math.max(value.proofExpiresAt, value.challenge.expiresAt) <= now) this.issued.delete(key)
  }

  private reserve(clientNonce: string, clientKind: BrokerChallenge['clientKind'], context: string, now: number, credential?: string): StoredChallenge {
    if (this.pending.size >= MAX_PENDING) throw new Error('CHALLENGE_LIMIT')
    const challenge: StoredChallenge = { version: 1, clientKind, bootId: this.bootId, challengeNonce: randomBytes(24).toString('base64url'), clientNonce, expiresAt: now + TTL_MS, context, ...(credential ? { credential } : {}) }
    this.pending.set(challenge.challengeNonce, challenge)
    return challenge
  }

  private answer(token: Buffer, challenge: StoredChallenge): BrokerChallenge & { serverProof: string } {
    const { version, clientKind, bootId, challengeNonce, clientNonce, expiresAt } = challenge
    return { version, clientKind, bootId, challengeNonce, clientNonce, expiresAt, serverProof: serverChallengeProof(token, challenge) }
  }

  consume(token: Buffer, headers: Record<string, string | string[] | undefined>, context: string | readonly string[], method: string, path: string, body: Uint8Array, now = Date.now()): BrokerChallenge | null {
    const bootId = headers['x-kv-boot-id']; const nonce = headers['x-kv-challenge']; const clientNonce = headers['x-kv-client-nonce']
    const expiresAtText = headers['x-kv-expires-at']; const claimedHash = headers['x-kv-body-sha256']; const signature = headers['x-kv-signature']
    if (headers['x-kv-auth-version'] !== '1' || typeof bootId !== 'string' || typeof nonce !== 'string' || typeof clientNonce !== 'string' ||
        typeof expiresAtText !== 'string' || !/^\d{13}$/u.test(expiresAtText) || typeof claimedHash !== 'string' || !HASH.test(claimedHash) || typeof signature !== 'string') return null
    const stored = this.pending.get(nonce)
    if (!stored) return null
    if (stored.credential !== undefined && stored.credential !== bodySha256(token)) return null
    const expiresAt = Number(expiresAtText)
    if (stored.bootId !== bootId || stored.clientNonce !== clientNonce || stored.expiresAt !== expiresAt || !(typeof context === 'string' ? stored.context === context : context.includes(stored.context)) || expiresAt <= now || claimedHash !== bodySha256(body)) return null
    const expected = requestProof(token, stored, method, path, claimedHash)
    if (!safeProofEqual(expected, signature)) return null
    this.pending.delete(nonce)
    return stored
  }
}
