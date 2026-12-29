import { VaultSignerHolder } from '../core/deviceIdentity'
import { prepareDeviceSigner, projectVerifiedEd25519Raw32, signWithEnrolledDeviceKey } from '../core/deviceSigningKey'
import { readUseOnlyEnrollment, USE_ONLY_ENROLLMENT_FORMAT, USE_ONLY_ENROLLMENT_TTL_MS,
  useOnlyEnrollmentBytes, useOnlyEnrollmentComparisonCode, type UseOnlyEnrollment } from '../core/useOnlyDeviceEnrollment'
import { indexedDbDeviceLocalStore } from '../storage/deviceLocalStore'
import type { VaultSession } from '../storage/vaultPersistence'
import { listOwnDevices } from './ownerAdministration'
import { readUseOnlyEnrollmentDevice, registerScannedUseOnlyRoot } from './useOnlySync'
import { t } from '../i18n/translate.ts'

export async function createUseOnlyDeviceEnrollment(session: VaultSession): Promise<{
  qr: string; comparisonCode: string; expiresAt: number
}> {
  if (session.identity.role === 'owner') throw new Error(t('受取側のスタッフ端末で QR を表示してください。'))
  const devices = await listOwnDevices(session)
  const current = devices.find((device) => device.current && device.revokedAt === null)
  if (!current) throw new Error(t('この端末の同期登録を確認できません。'))
  const holder = new VaultSignerHolder()
  try {
    const signer = await prepareDeviceSigner(holder, indexedDbDeviceLocalStore, session.personal.dek, current.id)
    const enrollment = {
      format: USE_ONLY_ENROLLMENT_FORMAT, organizationId: session.identity.organizationId,
      userId: session.identity.userId, deviceId: current.id, deviceName: current.name,
      signingGeneration: signer.keyGeneration, signingPublicKey: projectVerifiedEd25519Raw32(signer.publicKeyBase64Url),
      expiresAt: Date.now() + USE_ONLY_ENROLLMENT_TTL_MS,
    } satisfies Omit<UseOnlyEnrollment, 'signature'>
    const signature = await signWithEnrolledDeviceKey(indexedDbDeviceLocalStore, session.personal.dek, current.id,
      (generation) => {
        if (generation !== signer.keyGeneration) throw new Error(t('照合する署名鍵の世代が変わりました。'))
        return useOnlyEnrollmentBytes(enrollment)
      })
    if (!signature) throw new Error(t('照合する署名鍵を読み込めません。'))
    const signed = { ...enrollment, signature }
    return { qr: JSON.stringify(signed), comparisonCode: await useOnlyEnrollmentComparisonCode(signed),
      expiresAt: enrollment.expiresAt }
  } finally {
    holder.clear()
  }
}

export async function inspectUseOnlyDeviceEnrollment(session: VaultSession, qr: string): Promise<{
  deviceName: string; userName: string; comparisonCode: string; expiresAt: number
}> {
  if (session.identity.role !== 'owner') throw new Error(t('管理者の端末で QR を読み取ってください。'))
  const enrollment = await readUseOnlyEnrollment(qr, session.identity.organizationId)
  const device = await readUseOnlyEnrollmentDevice(session, enrollment)
  if (device.deviceName !== enrollment.deviceName) throw new Error(t('照合する端末の名前が一致しません。'))
  return { ...device, comparisonCode: await useOnlyEnrollmentComparisonCode(enrollment), expiresAt: enrollment.expiresAt }
}

export async function confirmUseOnlyDeviceEnrollment(session: VaultSession, qr: string): Promise<void> {
  await inspectUseOnlyDeviceEnrollment(session, qr)
  const { organizationId, userId, deviceId, signingGeneration, signingPublicKey } =
    await readUseOnlyEnrollment(qr, session.identity.organizationId)
  await registerScannedUseOnlyRoot(session, { organizationId, userId, deviceId, signingGeneration, signingPublicKey })
}
