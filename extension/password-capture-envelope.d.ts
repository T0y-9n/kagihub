export interface PasswordCaptureEnvelope {
  version: 1
  id: string
  sessionId: string
  expiresAt: number
  origin: string
  tabId: number
  documentId: string
  ephemeralPublicKey: string
  iv: string
  ciphertext: string
}

export function encryptPasswordCaptureEnvelope(
  candidate: { id: string; expiresAt: number; origin: string; tabId: number; documentId: string },
  publicKeyBase64Url: string,
  sessionId: string,
): Promise<PasswordCaptureEnvelope>
