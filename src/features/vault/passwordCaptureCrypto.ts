import type { PasswordCaptureEnvelope } from '../../../extension/password-capture-envelope.js'
import type { PasswordCaptureCandidate } from './passwordCapture'
import { t } from '../../i18n/translate.ts'

export interface PasswordCaptureSession {
  id: string
  privateKey: CryptoKey
  publicKey: string
}

const MAX_CAPTURE_CIPHERTEXT_LENGTH = 100_000

export async function createPasswordCaptureVaultBinding(vault: {
  identity: { spaceIds: { personal: string; shared: string } }
  personal: { envelope: { vaultId: string } }
  shared: { envelope: { vaultId: string } }
}): Promise<string> {
  if (!vault?.identity?.spaceIds || ['personal', 'shared'].some(space => {
    const kind = space as 'personal' | 'shared'
    const spaceId = vault.identity.spaceIds[kind]
    const vaultId = vault[kind]?.envelope?.vaultId
    return typeof spaceId !== 'string' || spaceId.length < 1 || spaceId.length > 128 ||
      typeof vaultId !== 'string' || vaultId.length < 1 || vaultId.length > 128
  })) {
    throw new TypeError(t('金庫の識別情報を確認できません。'))
  }
  const bytes = new TextEncoder().encode(JSON.stringify([
    vault.identity.spaceIds.personal, vault.personal.envelope.vaultId,
    vault.identity.spaceIds.shared, vault.shared.envelope.vaultId,
  ]))
  const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', bytes))
  return toBase64Url(digest)
}

function toBase64Url(value: Uint8Array): string {
  let binary = ''
  for (const byte of value) binary += String.fromCharCode(byte)
  return btoa(binary).replace(/\+/gu, '-').replace(/\//gu, '_').replace(/=+$/u, '')
}

function fromBase64Url(value: string): Uint8Array<ArrayBuffer> {
  if (!/^[A-Za-z0-9_-]+$/u.test(value)) throw new TypeError(t('資格情報候補の暗号形式が正しくありません。'))
  const base64 = value.replace(/-/gu, '+').replace(/_/gu, '/').padEnd(Math.ceil(value.length / 4) * 4, '=')
  const decoded = Uint8Array.from(atob(base64), (character) => character.charCodeAt(0))
  const result = new Uint8Array(decoded.length)
  result.set(decoded)
  return result
}

export async function createPasswordCaptureSession(): Promise<PasswordCaptureSession> {
  const pair = await crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, false, ['deriveKey'])
  const publicKey = await crypto.subtle.exportKey('raw', pair.publicKey)
  return { id: crypto.randomUUID(), privateKey: pair.privateKey, publicKey: toBase64Url(new Uint8Array(publicKey)) }
}

export async function decryptPasswordCaptureEnvelope(
  value: unknown,
  session: PasswordCaptureSession,
): Promise<PasswordCaptureCandidate> {
  if (!value || typeof value !== 'object' || Array.isArray(value)) throw new TypeError(t('資格情報候補の暗号形式が正しくありません。'))
  const envelope = value as Partial<PasswordCaptureEnvelope>
  if (envelope.version !== 1 || envelope.sessionId !== session.id ||
    typeof envelope.id !== 'string' || envelope.id.length < 1 || envelope.id.length > 128 ||
    !Number.isFinite(envelope.expiresAt) || (envelope.expiresAt as number) <= Date.now() ||
    typeof envelope.origin !== 'string' || envelope.origin.length > 2048 ||
    !Number.isSafeInteger(envelope.tabId) || (envelope.tabId as number) < 0 ||
    typeof envelope.documentId !== 'string' || envelope.documentId.length < 1 || envelope.documentId.length > 256 ||
    typeof envelope.ephemeralPublicKey !== 'string' || envelope.ephemeralPublicKey.length > 256 ||
    typeof envelope.iv !== 'string' || envelope.iv.length > 64 ||
    typeof envelope.ciphertext !== 'string' || envelope.ciphertext.length > MAX_CAPTURE_CIPHERTEXT_LENGTH) {
    throw new TypeError(t('資格情報候補は期限切れか、別の解錠中に作成されています。'))
  }
  try {
    const origin = new URL(envelope.origin).origin
    if (new URL(envelope.origin).protocol !== 'https:' || origin !== envelope.origin) throw new Error()
  } catch { throw new TypeError(t('資格情報候補の送信元が正しくありません。')) }
  const peerKey = await crypto.subtle.importKey(
    'raw', fromBase64Url(envelope.ephemeralPublicKey), { name: 'ECDH', namedCurve: 'P-256' }, false, [],
  )
  const decryptionKey = await crypto.subtle.deriveKey(
    { name: 'ECDH', public: peerKey }, session.privateKey,
    { name: 'AES-GCM', length: 256 }, false, ['decrypt'],
  )
  const candidateId = envelope.id
  const additionalData = new TextEncoder().encode(`key-vault-password-capture:v1:${session.id}:${candidateId}`)
  const plaintext = await crypto.subtle.decrypt(
    { name: 'AES-GCM', iv: fromBase64Url(envelope.iv), additionalData, tagLength: 128 },
    decryptionKey,
    fromBase64Url(envelope.ciphertext),
  )
  const candidate = JSON.parse(new TextDecoder().decode(plaintext)) as PasswordCaptureCandidate
  if (candidate.id !== candidateId || candidate.expiresAt !== envelope.expiresAt || candidate.origin !== envelope.origin ||
    candidate.tabId !== envelope.tabId || candidate.documentId !== envelope.documentId) throw new TypeError(t('資格情報候補の識別が一致しません。'))
  return candidate
}
