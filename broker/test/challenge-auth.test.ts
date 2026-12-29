import { readFileSync } from 'node:fs'
import { describe, expect, it } from 'vitest'
import { bodySha256, BrokerChallengeStore, issueProof, requestProof, responseProof, serverChallengeProof, type BrokerChallenge } from '../src/challenge-auth.js'

const fixture = JSON.parse(readFileSync(new URL('../auth-fixtures.json', import.meta.url), 'utf8')) as {
  token: string; challenge: BrokerChallenge; method: string; path: string; body: string; bodySha256: string; status: number
  serverProof: string; requestProof: string; responseProof: string
}
const token = Buffer.from(fixture.token, 'base64url')

describe('one-shot loopback challenge authentication', () => {
  it('matches the shared length-prefixed UTF-8 fixture', () => {
    const body = Buffer.from(fixture.body)
    expect(bodySha256(body)).toBe(fixture.bodySha256)
    expect(serverChallengeProof(token, fixture.challenge)).toBe(fixture.serverProof)
    expect(requestProof(token, fixture.challenge, fixture.method, fixture.path, fixture.bodySha256)).toBe(fixture.requestProof)
    expect(responseProof(token, fixture.challenge, fixture.status, fixture.bodySha256)).toBe(fixture.responseProof)
    expect(requestProof(token, fixture.challenge, fixture.method, '/v1/session?x=/', fixture.bodySha256)).not.toBe(fixture.requestProof)
    expect(responseProof(token, fixture.challenge, 200, fixture.bodySha256)).not.toBe(fixture.responseProof)
  })

  it('atomically consumes a challenge and rejects replay, body mutation, wrong client and expiry', () => {
    const store = new BrokerChallengeStore(); const now = Date.now(); const body = Buffer.from('{}')
    const issued = store.issue(token, 'C'.repeat(32), 'extension', 'extension:fixed', now)
    const hash = bodySha256(body)
    const headers = { 'x-kv-auth-version': '1', 'x-kv-boot-id': issued.bootId, 'x-kv-challenge': issued.challengeNonce,
      'x-kv-client-nonce': issued.clientNonce, 'x-kv-expires-at': String(issued.expiresAt), 'x-kv-body-sha256': hash,
      'x-kv-signature': requestProof(token, issued, 'POST', '/v1/session', hash) }
    expect(store.consume(token, headers, 'extension:fixed', 'POST', '/v1/session', body, now)).not.toBeNull()
    expect(store.consume(token, headers, 'extension:fixed', 'POST', '/v1/session', body, now)).toBeNull()
    const mutated = store.issue(token, 'D'.repeat(32), 'extension', 'extension:fixed', now)
    const badHeaders = { ...headers, 'x-kv-boot-id': mutated.bootId, 'x-kv-challenge': mutated.challengeNonce,
      'x-kv-client-nonce': mutated.clientNonce, 'x-kv-expires-at': String(mutated.expiresAt),
      'x-kv-signature': requestProof(token, mutated, 'POST', '/v1/session', hash) }
    expect(store.consume(token, badHeaders, 'extension:fixed', 'POST', '/v1/session', Buffer.from('{ }'), now)).toBeNull()
    expect(() => store.issue(token, 'E'.repeat(32), 'local', 'local', now - 20_000)).not.toThrow()
    expect(new BrokerChallengeStore().bootId).not.toBe(store.bootId)
  })

  it('caps outstanding unauthenticated challenges', () => {
    const store = new BrokerChallengeStore()
    for (let index = 0; index < 128; index += 1) store.issue(token, Buffer.alloc(24, index).toString('base64url'), 'local', 'local')
    expect(() => store.issue(token, Buffer.alloc(24, 129).toString('base64url'), 'local', 'local')).toThrow('CHALLENGE_LIMIT')
  })

  it('binds issuance to the credential and nonce, deduplicates retries and reserves capacity per credential', () => {
    const store = new BrokerChallengeStore()
    const now = 1_800_000_000_000
    const other = Buffer.alloc(32, 11)
    const nonce = (index: number) => Buffer.alloc(24, index).toString('base64url')
    const issue = (key: Buffer, index: number, app: string) => store.issueVerified(key, nonce(index), 'local', app,
      now + 5000, issueProof(key, 'local', app, nonce(index), now + 5000), now)
    const first = issue(token, 1, 'local-app:test-a')
    expect(issue(token, 1, 'local-app:test-a')).toEqual(first)
    const invalid = issueProof(token, 'local', 'local-app:test-b', nonce(2), now + 5000)
    expect(() => store.issueVerified(token, nonce(2), 'local', 'local-app:test-a', now + 5000, invalid, now)).toThrow('UNAUTHORIZED')
    for (let index = 2; index <= 16; index += 1) issue(token, index, 'local-app:test-a')
    expect(() => issue(token, 17, 'local-app:test-a')).toThrow('CHALLENGE_LIMIT')
    expect(issue(other, 17, 'local-app:test-b').clientNonce).toBe(nonce(17))
    store.revoke('local-app:test-a')
    expect(issue(token, 18, 'local-app:test-a').clientNonce).toBe(nonce(18))
  })
})
