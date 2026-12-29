import { expect, it } from 'vitest'
import { toBase64Url } from './encoding'
import * as enrollment from './useOnlyDeviceEnrollment'

it('既存端末の照合用 QR は組織、端末名、期限と署名鍵を照合する', async () => {
  const pair = await crypto.subtle.generateKey('Ed25519', true, ['sign', 'verify'])
  const now = 1_800_000_000_000
  const payload = {
    format: 'key-vault/use-only-device-enrollment/v1' as const,
    organizationId: crypto.randomUUID(), userId: crypto.randomUUID(), deviceId: crypto.randomUUID(),
    deviceName: 'スタッフの端末', signingGeneration: 1, expiresAt: now + 60_000,
    signingPublicKey: toBase64Url(new Uint8Array(await crypto.subtle.exportKey('raw', pair.publicKey))),
  }
  const signature = toBase64Url(new Uint8Array(await crypto.subtle.sign('Ed25519', pair.privateKey,
    enrollment.useOnlyEnrollmentBytes(payload) as BufferSource)))
  const qr = JSON.stringify({ ...payload, signature })
  await expect(enrollment.readUseOnlyEnrollment(qr, payload.organizationId, now))
    .resolves.toEqual({ ...payload, signature })
  await expect(enrollment.readUseOnlyEnrollment(qr, crypto.randomUUID(), now)).rejects.toThrow()
  await expect(enrollment.readUseOnlyEnrollment(qr, payload.organizationId, payload.expiresAt)).rejects.toThrow()
  await expect(enrollment.readUseOnlyEnrollment(JSON.stringify({ ...payload, deviceName: '別の端末', signature }),
    payload.organizationId, now)).rejects.toThrow()
})
