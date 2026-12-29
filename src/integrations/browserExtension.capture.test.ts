import { expect, it } from 'vitest'
import {
  acknowledgePasswordCapture,
  acknowledgePasswordCaptureLossNotice,
  getPasswordCaptureLossNotice,
  listPasswordCaptureNotices,
  openPasswordCapture,
  registerPasswordCaptureKey,
} from './browserExtension'

const extensionId = 'a'.repeat(32)
const missingBrowserApi = 'Chromium拡張との接続APIを利用できません。'

it('refuses password-capture operations when the real Chromium extension API is absent', async () => {
  expect((globalThis as typeof globalThis & { chrome?: unknown }).chrome).toBeUndefined()

  await expect(listPasswordCaptureNotices(extensionId, 'unlock'))
    .rejects.toThrow(missingBrowserApi)
  await expect(openPasswordCapture(extensionId, {
    id: 'candidate', origin: 'https://login.example.test', sessionId: 'unlock', expiresAt: Date.now() + 60_000,
  })).rejects.toThrow(missingBrowserApi)
  await expect(acknowledgePasswordCapture(extensionId, 'unlock', 'candidate'))
    .rejects.toThrow(missingBrowserApi)
  await expect(registerPasswordCaptureKey(extensionId, { id: 'unlock', publicKey: 'public' }, 'A'.repeat(43)))
    .rejects.toThrow(missingBrowserApi)
  await expect(getPasswordCaptureLossNotice(extensionId, 'unlock', 'A'.repeat(43))).rejects.toThrow(missingBrowserApi)
  await expect(acknowledgePasswordCaptureLossNotice(extensionId, 'unlock', 'A'.repeat(43), 'notice-id'))
    .rejects.toThrow(missingBrowserApi)
})
