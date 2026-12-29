export type DesktopRequestStep = 'session' | 'pair_start' | 'pair_confirm'
/** What the extension sends; the native host adds its own fields around it. */
export interface DesktopRequest {
  device_fill_key_id: string
  public_key_base64url: string
  step: DesktopRequestStep
  /** Random and new for every request: the signed answer belongs to this one. */
  challenge: string
  /** pair_start: the seal over the extension's random value. */
  commitment?: string
  /** pair_confirm: the random value itself. */
  nonce?: string
}
export interface StoredDesktopSigningKey { publicKey: string; pkcs8: string }
export interface DesktopSigningKey { publicKey: string; privateKey: CryptoKey }
export interface DesktopAnswer {
  schema_version: 1
  request_id: string
  status: 'ok' | 'pairing' | 'consent_required' | 'denied' | 'locked'
  expires_at: number
  app_nonce?: string
  capsule?: Record<string, unknown>
}
export type SignedDesktopAnswer = DesktopAnswer & { app_public_key: string; signature: string }
export function isToken(value: unknown): value is string
export function randomToken(): string
export function createDesktopSigningKey(): Promise<StoredDesktopSigningKey>
export function importDesktopSigningKey(stored: StoredDesktopSigningKey): Promise<CryptoKey>
export function signDesktopAnswer(request: DesktopRequest, answer: DesktopAnswer, key: DesktopSigningKey): Promise<SignedDesktopAnswer>
export function verifyDesktopAnswer(request: DesktopRequest, answer: unknown, appPublicKey: string, now?: number): Promise<SignedDesktopAnswer>
export function pairingCommitment(request: Pick<DesktopRequest, 'device_fill_key_id' | 'public_key_base64url'>, extensionNonce: string): Promise<string>
export function pairingCode(parts: {
  request: Pick<DesktopRequest, 'device_fill_key_id' | 'public_key_base64url'>
  appPublicKey: string
  extensionNonce: string
  appNonce: string
}): Promise<string>
export function readableCode(code: string): string
