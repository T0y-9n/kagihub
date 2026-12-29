import { createCipheriv, createDecipheriv, createHash, createHmac, hkdfSync, randomBytes, randomUUID, timingSafeEqual } from 'node:crypto'
import type { IncomingHttpHeaders } from 'node:http'

interface DeliveryBinding {
  appId: string
  requestId: string
  handoffId: string
}

export interface ProtectedDelivery {
  version: 2
  deliveryId: string
  timestamp: number
  nonce: string
  ciphertext: string
}

export interface DeliveryReceipt {
  version: 2
  deliveryId: string
  timestamp: number
  proof: string
}

const protocol = 'key-vault/app-delivery/v2'
const maxClockSkewMs = 30_000

export function protectedDeliveryBinding(headers: IncomingHttpHeaders, appId: string): DeliveryBinding | null {
  const requestId = headers['x-kv-request']
  const handoffId = headers['x-kv-handoff']
  if (headers['x-kv-app'] !== appId || headers['x-kv-delivery-protocol'] !== '2'
    || typeof requestId !== 'string' || typeof handoffId !== 'string'
    || !/^[A-Za-z0-9_-]{43}$/u.test(handoffId)) return null
  return { appId, requestId, handoffId }
}

function deriveKey(key: Buffer, purpose: 'body' | 'receipt'): Buffer {
  if (key.length !== 32) throw new Error('INVALID_DELIVERY_KEY')
  return Buffer.from(hkdfSync('sha256', key, protocol, purpose, 32))
}

function authenticatedData(binding: DeliveryBinding, envelope: ProtectedDelivery): Buffer {
  const { appId, requestId, handoffId } = binding
  const { version, deliveryId, timestamp } = envelope
  return Buffer.from(JSON.stringify([protocol, version, appId, requestId, handoffId, deliveryId, timestamp]))
}

function decode(value: unknown): Buffer | null {
  if (typeof value !== 'string' || !/^[A-Za-z0-9_-]+$/u.test(value)) return null
  const bytes = Buffer.from(value, 'base64url')
  return bytes.toString('base64url') === value ? bytes : null
}

export function sealDelivery(key: Buffer, binding: DeliveryBinding, body: Buffer, now: number): ProtectedDelivery {
  const nonce = randomBytes(12)
  const envelope: ProtectedDelivery = {
    version: 2, deliveryId: randomUUID(), timestamp: now, nonce: nonce.toString('base64url'), ciphertext: '',
  }
  const cipher = createCipheriv('aes-256-gcm', deriveKey(key, 'body'), nonce)
  cipher.setAAD(authenticatedData(binding, envelope))
  envelope.ciphertext = Buffer.concat([cipher.update(body), cipher.final(), cipher.getAuthTag()]).toString('base64url')
  return envelope
}

export function openDelivery(key: Buffer, binding: DeliveryBinding, input: unknown, now: number, expiresAt: number): Buffer | null {
  if (!input || typeof input !== 'object') return null
  const envelope = input as ProtectedDelivery
  if (envelope.version !== 2 || typeof envelope.deliveryId !== 'string'
    || !/^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/u.test(envelope.deliveryId)
    || !Number.isSafeInteger(envelope.timestamp) || Math.abs(now - envelope.timestamp) > maxClockSkewMs
    || now >= expiresAt || envelope.timestamp >= expiresAt) return null
  const nonce = decode(envelope.nonce)
  const ciphertext = decode(envelope.ciphertext)
  if (nonce?.length !== 12 || !ciphertext || ciphertext.length < 16) return null
  try {
    const decipher = createDecipheriv('aes-256-gcm', deriveKey(key, 'body'), nonce)
    decipher.setAAD(authenticatedData(binding, envelope))
    decipher.setAuthTag(ciphertext.subarray(-16))
    return Buffer.concat([decipher.update(ciphertext.subarray(0, -16)), decipher.final()])
  } catch {
    return null
  }
}

function receiptProof(key: Buffer, binding: DeliveryBinding, envelope: ProtectedDelivery): Buffer {
  const digest = createHash('sha256').update(JSON.stringify([envelope.nonce, envelope.ciphertext])).digest()
  return createHmac('sha256', deriveKey(key, 'receipt'))
    .update(authenticatedData(binding, envelope)).update(digest).digest()
}

export function signReceipt(key: Buffer, binding: DeliveryBinding, envelope: ProtectedDelivery): DeliveryReceipt {
  return { version: 2, deliveryId: envelope.deliveryId, timestamp: envelope.timestamp, proof: receiptProof(key, binding, envelope).toString('base64url') }
}

export function verifyReceipt(key: Buffer, binding: DeliveryBinding, envelope: ProtectedDelivery, input: unknown): boolean {
  if (!input || typeof input !== 'object') return false
  const receipt = input as ReturnType<typeof signReceipt>
  if (receipt.version !== 2 || receipt.deliveryId !== envelope.deliveryId || receipt.timestamp !== envelope.timestamp) return false
  const proof = decode(receipt.proof)
  return proof?.length === 32 && key.length === 32 && timingSafeEqual(proof, receiptProof(key, binding, envelope))
}
