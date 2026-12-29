import { fromB64url, sealUseOnlyCapsuleWeb } from '../../core/useOnlyCapsule.ts'

export interface DesktopPasswordCandidate {
  id: string
  origin: string
  username: string
  password: string
  passwordKind: 'new' | 'changed'
  capturedAt: number
}

export async function buildDesktopPasswordCaptureCapsule(input: {
  requestId: string
  deviceFillKeyId: string
  publicKeyBase64url: string
  candidate: DesktopPasswordCandidate
}): Promise<Record<string, unknown>> {
  const value = JSON.stringify({ schema_version: 1, ...input.candidate })
  return sealUseOnlyCapsuleWeb({
    share_id: input.requestId,
    entry_ref: `password-capture:${input.candidate.id}`,
    recipient_device_id: 'desktop',
    device_fill_key_id: input.deviceFillKeyId,
    capsule_revision: 1,
    allowed_origins: [],
    recipientPublicKey: fromB64url(input.publicKeyBase64url),
    plaintext: { fields: [{ purpose: 'password', label: 'password-capture-v1', value }], macro_id: null },
  })
}
