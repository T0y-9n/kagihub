import { invoke, isTauri } from '@tauri-apps/api/core'
import type { PasswordCaptureEnvelope } from '../../../extension/password-capture-envelope.js'
import type { PasswordCaptureCandidate } from '../vault/passwordCapture'
import { createPasswordCaptureSession, decryptPasswordCaptureEnvelope, type PasswordCaptureSession } from '../vault/passwordCaptureCrypto'

let captureSession: PasswordCaptureSession | null = null

export async function desktopPasswordCapturePublicKey() {
  captureSession ??= await createPasswordCaptureSession()
  return { id: captureSession.id, publicKey: captureSession.publicKey }
}

export function clearDesktopPasswordCaptureKey() { captureSession = null }

export async function pullDesktopPasswordCapture(): Promise<{ requestId: string; envelope: PasswordCaptureEnvelope; candidate: PasswordCaptureCandidate } | null> {
  if (!isTauri() || !captureSession) return null
  const pending = await invoke<Record<string, unknown> | null>('password_capture_pending')
  if (!pending) return null
  const requestId = String(pending.request_id ?? '')
  try {
    const envelope = pending.capsule as unknown as PasswordCaptureEnvelope
    return { requestId, envelope, candidate: await decryptPasswordCaptureEnvelope(envelope, captureSession) }
  } catch {
    await answerDesktopPasswordCapture(requestId, 'discarded')
    return null
  }
}

export async function answerDesktopPasswordCapture(requestId: string, status: 'accepted' | 'discarded' | 'locked') {
  if (!requestId) return
  await invoke('password_capture_respond', { requestId, response: { schema_version: 1, request_id: requestId, status } })
}
