import { randomBytes, randomUUID } from 'node:crypto'
import { afterEach, beforeEach, describe, expect, it } from 'vitest'
import { APP_SIGNATURE_MESSAGE_MAX_BYTES, isReadableSignatureMessage } from '../src/app-signature.js'
import { startBroker, type BrokerHarness } from './handoff-harness.js'

const point = (value: number) => String.fromCodePoint(value)

describe('app signature request', () => {
  let harness: BrokerHarness
  beforeEach(async () => {
    harness = await startBroker(randomBytes(32).toString('base64url'), `chrome-extension://${'c'.repeat(32)}`)
    expect((await harness.call('local', 'POST', '/v1/apps/register', {
      appId: 'sample-app', displayName: 'Sample', deliverUrl: 'http://127.0.0.1:9031/v1/keyvault/deliver',
      deliverKeyB64: randomBytes(32).toString('base64url'), expiresAt: Date.now() + 600_000, deliveryProtocol: 2,
    })).status).toBe(200)
  })
  afterEach(async () => { await harness.close() })

  const ask = (overrides: Record<string, unknown> = {}) => harness.call('local', 'POST', '/v1/apps/sample-app/handoff', {
    requestId: randomUUID(), purpose: 'app_signature', message: '注文 42 を確定する\n合計 1,200 円', expiresAt: Date.now() + 60_000, ...overrides,
  })

  it('hands the exact text to the vault for a person to read', async () => {
    const asked = await ask()
    expect(asked.status).toBe(202)
    expect((await harness.call('local', 'GET', '/v1/apps/pending')).body).toMatchObject({ handoffs: [{
      appId: 'sample-app', purpose: 'app_signature', message: '注文 42 を確定する\n合計 1,200 円', match: { email: '', hosts: [] },
    }] })
  })

  it('refuses a request that asks for a credential and a signature together', async () => {
    expect((await ask({ match: { email: 'user@example.com', hosts: ['example.com'] } })).status).toBe(400)
    expect((await ask({ target: { dest: 'user@example.com:/etc/x' } })).status).toBe(400)
    expect((await ask({ message: undefined })).status).toBe(400)
    expect((await ask({ purpose: 'mail_account', match: { email: 'user@example.com', hosts: [] } })).status).toBe(400)
  })

  it('refuses text that a person cannot see as it is', async () => {
    for (const hidden of [0x00, 0x0d, 0x1b, 0x7f, 0x85, 0xad, 0x34f, 0x115f, 0x200b, 0x200d, 0x202e, 0x2028, 0x2066, 0x2800, 0x3164, 0xfe0f, 0xfeff, 0xe0041, 0xe000, 0xa0, 0x2003]) {
      const message = `支払い${point(hidden)}承認`
      expect(isReadableSignatureMessage(message), hidden.toString(16)).toBe(false)
    }
    expect((await ask({ message: `支払い${point(0x202e)}承認` })).status).toBe(400)
    for (const message of ['', ' ', ' 先頭の空白', '末尾の改行\n', '\ud800']) expect(isReadableSignatureMessage(message)).toBe(false)
    for (const message of ['a', '全角\u3000の空白', '字下げ\n\tあり', '絵文字 😀']) expect(isReadableSignatureMessage(message)).toBe(true)
  })

  it('refuses blank marks, letters that run right to left, and piled-up accents', () => {
    for (const blank of [0x1d159, 0x16fe4, 0x13441, 0x13442]) expect(isReadableSignatureMessage(`支払い${point(blank)}承認`), blank.toString(16)).toBe(false)
    // Right-to-left letters move the numbers around them on the screen.
    for (const letter of [0x5d0, 0x627, 0x7ca, 0xfb1d, 0xfe8d, 0x10800, 0x1e900]) expect(isReadableSignatureMessage(`Pay ${point(letter)} 100 5 yen`), letter.toString(16)).toBe(false)
    expect(isReadableSignatureMessage(`a${point(0x301).repeat(4)}`)).toBe(false)
    expect(isReadableSignatureMessage(`か${point(0x3099)} e${point(0x302)}${point(0x301)}`)).toBe(true)
  })

  it('measures the size as JSON, so escaping cannot grow the pending list past its limit', () => {
    expect(isReadableSignatureMessage('a'.repeat(APP_SIGNATURE_MESSAGE_MAX_BYTES - 2))).toBe(true)
    expect(isReadableSignatureMessage('a'.repeat(APP_SIGNATURE_MESSAGE_MAX_BYTES - 1))).toBe(false)
    expect(isReadableSignatureMessage('"'.repeat(APP_SIGNATURE_MESSAGE_MAX_BYTES / 2))).toBe(false)
    expect(isReadableSignatureMessage('あ'.repeat(1400))).toBe(false)
  })
})
