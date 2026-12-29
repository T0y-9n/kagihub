import { sha256, utf8 } from './encoding'
import { isIdentityUuid } from './identityUuid'
import type { UseOnlyDeviceIdentity } from './useOnlyDeviceCertificate'
import { verifyUseOnlyDeviceSignature } from './useOnlyRecipientTrust'
import { t } from '../i18n/translate.ts'

export const USE_ONLY_ENROLLMENT_FORMAT = 'key-vault/use-only-device-enrollment/v1'
export const USE_ONLY_ENROLLMENT_TTL_MS = 120_000

interface UseOnlyEnrollmentFields extends UseOnlyDeviceIdentity {
  format: typeof USE_ONLY_ENROLLMENT_FORMAT
  deviceName: string
  expiresAt: number
}

export interface UseOnlyEnrollment extends UseOnlyEnrollmentFields {
  signature: string
}

export function useOnlyEnrollmentBytes(enrollment: UseOnlyEnrollmentFields): Uint8Array {
  return utf8(JSON.stringify([enrollment.format, enrollment.organizationId, enrollment.userId,
    enrollment.deviceId, enrollment.deviceName, enrollment.signingGeneration, enrollment.signingPublicKey, enrollment.expiresAt]))
}

export async function useOnlyEnrollmentComparisonCode(enrollment: UseOnlyEnrollment): Promise<string> {
  const digest = await sha256(useOnlyEnrollmentBytes(enrollment))
  return String(new DataView(digest.buffer, digest.byteOffset, digest.byteLength).getUint32(0) % 1_000_000).padStart(6, '0')
}

export async function readUseOnlyEnrollment(qr: string, organizationId: string, now = Date.now()): Promise<UseOnlyEnrollment> {
  if (qr.length > 1024) throw new Error(t('端末照合の QR が正しくありません。'))
  let enrollment: UseOnlyEnrollment | null
  try { enrollment = JSON.parse(qr) as UseOnlyEnrollment | null }
  catch { throw new Error(t('端末照合の QR が正しくありません。')) }
  if (!enrollment || enrollment.format !== USE_ONLY_ENROLLMENT_FORMAT ||
      !isIdentityUuid(enrollment.organizationId) || enrollment.organizationId !== organizationId ||
      !isIdentityUuid(enrollment.userId) || !isIdentityUuid(enrollment.deviceId) ||
      typeof enrollment.deviceName !== 'string' || !enrollment.deviceName.trim() || enrollment.deviceName.length > 128 ||
      !Number.isSafeInteger(enrollment.signingGeneration) || enrollment.signingGeneration < 1 ||
      !Number.isSafeInteger(enrollment.expiresAt) || enrollment.expiresAt <= now ||
      enrollment.expiresAt > now + USE_ONLY_ENROLLMENT_TTL_MS ||
      !await verifyUseOnlyDeviceSignature(enrollment.signingPublicKey, useOnlyEnrollmentBytes(enrollment), enrollment.signature)) {
    throw new Error(t('端末照合の QR が無効か、有効期限が切れています。'))
  }
  return enrollment
}
