import type { SignedDesktopAnswer } from './desktop-trust.js'

export interface ExtensionFillKey { deviceFillKeyId: string; publicKeyBase64url: string; privateKey: CryptoKey }
export const PAIRING_LIFETIME_MS: number
export function createDesktopConnection(deps: {
  send: (message: Record<string, unknown>) => Promise<unknown>
  loadFillKey: () => Promise<ExtensionFillKey>
  trustedApp: { get: () => Promise<string | undefined>; set: (publicKey: string) => Promise<unknown> }
  waiting: { get: () => Promise<unknown>; set: (value: object | null) => Promise<unknown> }
}): {
  connected: () => Promise<boolean>
  session: () => Promise<{ answer: SignedDesktopAnswer; key: ExtensionFillKey }>
  start: () => Promise<{ code: string }>
  finish: (same: boolean, code: string) => Promise<void>
}
