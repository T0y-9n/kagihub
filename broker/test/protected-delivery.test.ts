import { randomBytes } from 'node:crypto'
import { expect, it } from 'vitest'
import { openDelivery, sealDelivery, signReceipt, verifyReceipt } from '../src/protected-delivery.js'

const now = 1_800_000_000_000
const binding = { appId: 'key-vault-cli', requestId: 'request', handoffId: 'handoff' }
const key = randomBytes(32)

it('opens the ciphertext and signs the receipt used by the Rust interoperability test', () => {
  const fixtureKey = Buffer.alloc(32, 7)
  const envelope = {
    version: 2 as const,
    deliveryId: '2f90c1cc-dc7a-49a4-aa59-c4d725c6eec1',
    timestamp: now,
    nonce: 'YlYg1DKRz24PHLvo',
    ciphertext: 'XvgyHhztA1Wegp3Fnb1BG2CW',
  }
  expect(openDelivery(fixtureKey, binding, envelope, now, now + 1)).toEqual(Buffer.from('{}'))
  expect(signReceipt(fixtureKey, binding, envelope).proof).toBe('VG73PwtoXgWVv3CKCuM50-smEaSe0UkXuYKL2Wg7TKM')
})

it('authenticates the ciphertext, request binding and time before opening the body', () => {
  const body = Buffer.from('local test credential')
  const envelope = sealDelivery(key, binding, body, now)
  expect(JSON.stringify(envelope)).not.toContain(body.toString())
  expect(sealDelivery(key, binding, body, now).nonce).not.toBe(envelope.nonce)
  expect(openDelivery(key, binding, envelope, now, now + 60_000)).toEqual(body)
  expect(openDelivery(key, { ...binding, requestId: 'other' }, envelope, now, now + 60_000)).toBeNull()
  expect(openDelivery(randomBytes(32), binding, envelope, now, now + 60_000)).toBeNull()
  expect(openDelivery(key, binding, { ...envelope, timestamp: now - 1 }, now, now + 60_000)).toBeNull()
  expect(openDelivery(key, binding, { ...envelope, ciphertext: randomBytes(24).toString('base64url') }, now, now + 60_000)).toBeNull()
  expect(openDelivery(key, binding, envelope, now + 60_000, now + 60_000)).toBeNull()
})

it('verifies a receipt only against the exact delivery and receiver key', () => {
  const envelope = sealDelivery(key, binding, Buffer.from('{}'), now)
  const receipt = signReceipt(key, binding, envelope)
  expect(verifyReceipt(key, binding, envelope, receipt)).toBe(true)
  expect(verifyReceipt(randomBytes(32), binding, envelope, receipt)).toBe(false)
  expect(verifyReceipt(key, binding, envelope, { ...receipt, timestamp: now - 1 })).toBe(false)
  expect(verifyReceipt(key, binding, sealDelivery(key, binding, Buffer.from('{}'), now), receipt)).toBe(false)
  expect(verifyReceipt(key, binding, envelope, { ok: true })).toBe(false)
})
