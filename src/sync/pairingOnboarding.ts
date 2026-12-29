import {
  decryptConfirmedDeviceTransfer,
  decryptVaultEnvelope,
  fromBase64Url,
  DevicePairingCryptoError,
  encryptConfirmedDeviceTransfer,
  generateDeviceToken,
  generatePairingKeyPair,
  hashDeviceToken,
  unwrapOrganizationManagementKey,
  unwrapSpaceKey,
  wrapSpaceKey,
  toBase64Url,
  type EncryptedDeviceTransferV2,
  validateKeyFile,
  type KeyFileV1,
  type PairingKeyPair,
  type DeviceTransferV1,
  type VaultEnvelope,
} from '../core'
import { t } from '../i18n/translate'
import { prepareDeviceSigner, readBoundDeviceId, signWithEnrolledDeviceKey } from '../core/deviceSigningKey'
import { VaultSignerHolder } from '../core/deviceIdentity'
import { personalRecoveryWrapContext, recoveryApprovalBytes, recoveryDeviceKey, recoverySharedDestination, recoveryTransferKeyFingerprint } from '../core/staffDeviceRecovery'
import { sealVaultRotationEnvelope } from '../core/vaultRotationEnvelope'
import { verifySyncRevision } from '../core/syncRevision'
import { useOnlyDeviceCertificateBytes } from '../core/useOnlyDeviceCertificate'
import { indexedDbDeviceLocalStore } from '../storage/deviceLocalStore'
import {
  indexedDbEncryptedVaultStore,
  readRevocationHistoryHead,
  storeRevocationHistoryHead,
} from '../storage/encryptedVaultStore'
import {
  installPairedDeviceTransfer,
  clearVaultSession,
  unlockPairedDeviceTransfer,
  type VaultSession,
} from '../storage/vaultPersistence'
import type { VaultEntry } from '../features/vault/types'
import { signTransferConfirmation, transferConfirmationCode, verifyTransferConfirmation, type TransferTranscript } from '../core/transferAuthentication'
import { clearDevicePairingSecrets, type ActiveDevicePairing, type DevicePairingInvitationPackage } from './pairingInvitation'
import { listOwnDevices } from './ownerAdministration'
import { readManagedPersonalSpace } from './ownerRecovery'
import { HttpDevicePairingClient, HttpEncryptedSyncTransport, type DevicePairingMode, type DevicePairingStatus, type PairingApprovalPayload } from './syncClient'
import { pinStaffRevocationKey, readVaultSyncConfig, refreshOwnerRevocationTrust, storePairedVaultSyncConfig,
  verifyPairedVaultSyncBaseline } from './vaultSync'
import { SyncStatusError } from './syncStatusError'

export interface PendingNewDevicePairing {
  baseUrl: string
  pairingId: string
  pairingCode: string
  organizationId: string
  userId: string
  mode: DevicePairingMode
  expiresAt: string
  deviceId: string
  keyPair: PairingKeyPair | null
  enrolledKeyPair: CryptoKeyPair | null
  secret: Uint8Array
  transcript: TransferTranscript
  comparisonCode: string
}

export interface PendingPairingApproval {
  baseUrl: string
  pairingId: string
  organizationId: string
  userId: string
  expiresAt: string
  newDevice: NonNullable<DevicePairingStatus['newDevice']>
  active: ActiveDevicePairing
  transcript: TransferTranscript
  recipientConfirmation: string
  comparisonCode: string
  submission?: PairingApprovalPayload
  mode: DevicePairingMode
}

export interface ReceivedNewDeviceTransfer {
  pending: PendingNewDevicePairing
  transfer: Awaited<ReturnType<typeof decryptConfirmedDeviceTransfer>>
  recoveryRecipient?: PairingKeyPair
}

export function clearPendingNewDevicePairing(pending: PendingNewDevicePairing): void {
  clearDevicePairingSecrets(pending)
  pending.enrolledKeyPair = null
}

function pairingTranscript(
  invitation: DevicePairingInvitationPackage,
  device: NonNullable<DevicePairingStatus['newDevice']>,
): TransferTranscript {
  const participant = { userId: invitation.userId, role: invitation.role }
  return {
    version: 2, purpose: 'device-pairing', pairingMode: invitation.mode, syncBaseUrl: invitation.syncBaseUrl,
    ...(invitation.recovery ? { staffRecovery: true } : {}),
    transferId: invitation.pairingId, organizationId: invitation.organizationId,
    sender: { ...participant, publicKey: invitation.senderPublicKey },
    recipient: { ...participant, deviceId: device.deviceId, publicKey: device.publicKey },
    ...(device.signingPublicKey === undefined ? {} : {
      recipientSigningKey: { publicKey: device.signingPublicKey, generation: 1 },
    }),
    recipientDeviceName: device.deviceName, expiresAt: Date.parse(invitation.expiresAt),
  }
}

async function pairingComparisonCode(transcript: TransferTranscript): Promise<string> {
  return transcript.staffRecovery
    ? (await recoveryDeviceKey(transcript.recipientSigningKey?.publicKey ?? '')).comparisonCode
    : transferConfirmationCode(transcript)
}

function matchesPairingStatus(status: DevicePairingStatus, invitation: DevicePairingInvitationPackage): boolean {
  return status.pairingId === invitation.pairingId && status.organizationId === invitation.organizationId &&
    status.userId === invitation.userId && status.mode === invitation.mode &&
    (status.targetDeviceId ?? null) === invitation.targetDeviceId && status.senderPublicKey === invitation.senderPublicKey &&
    Date.parse(status.expiresAt) === Date.parse(invitation.expiresAt)
}

export async function prepareCurrentUserPairingApproval(
  session: VaultSession,
  active: ActiveDevicePairing,
): Promise<PendingPairingApproval> {
  const { invitation } = active
  const sync = await readVaultSyncConfig(session)
  if (!sync || sync.baseUrl !== invitation.syncBaseUrl || !active.keyPair) {
    throw new Error(t('同期設定または端末追加の招待が一致しません。'))
  }
  const status = await new HttpDevicePairingClient(invitation.syncBaseUrl).status(invitation.pairingId, sync.deviceToken)
  if (status.state === 'cancelled') throw new SyncStatusError('cancelled', t('端末追加が取り消されました。招待を発行し直してください。'))
  if (status.state !== 'joined' || !status.newDevice || !status.recipientConfirmation) {
    throw new SyncStatusError('waiting', t('新端末の接続待ちではありません。'))
  }
  const expectedActor = invitation.recovery
    ? session.identity.role === 'owner' && session.identity.userId === session.identity.ownerUserId &&
      invitation.userId !== session.identity.userId
    : invitation.userId === session.identity.userId && invitation.role === session.identity.role
  if (!matchesPairingStatus(status, invitation) || invitation.organizationId !== session.identity.organizationId ||
      !expectedActor ||
      (invitation.targetDeviceId && status.newDevice.deviceId !== invitation.targetDeviceId)) {
    throw new Error(t('端末追加の対象が一致しません。'))
  }
  const transcript = pairingTranscript(invitation, status.newDevice)
  if (!await verifyTransferConfirmation(active.secret, 'recipient', transcript, status.recipientConfirmation)) {
    throw new Error(t('新端末の照合情報が一致しません。'))
  }
  return {
    baseUrl: invitation.syncBaseUrl, pairingId: invitation.pairingId, organizationId: invitation.organizationId,
    userId: invitation.userId, expiresAt: invitation.expiresAt, newDevice: status.newDevice, active, transcript,
    recipientConfirmation: status.recipientConfirmation, mode: invitation.mode,
    comparisonCode: await pairingComparisonCode(transcript),
  }
}

export async function approveCurrentUserPairing(
  prepared: PendingPairingApproval,
  session: VaultSession,
  comparisonConfirmed: boolean,
  // Sent along only when the person chose to on this screen; see DeviceTransferV1.keyFile.
  keyFileToSend?: KeyFileV1,
  confirmRecoveryWithHello?: (check: (userKek: Uint8Array) => Promise<boolean>) => Promise<boolean>,
): Promise<{ pairingId: string; state: 'approved'; expiresAt: string }> {
  if (!comparisonConfirmed) throw new Error(t('両端末の6桁の番号が一致したことを確認してください。'))
  const recovery = prepared.transcript.staffRecovery === true
  if (recovery && (!confirmRecoveryWithHello || keyFileToSend || session.identity.role !== 'owner' ||
      session.identity.userId !== session.identity.ownerUserId || prepared.userId === session.identity.userId)) {
    throw new Error(t('確認済みの管理者端末で、端末の本人確認を使って承認してください。'))
  }
  const keyFile = keyFileToSend === undefined ? undefined : await validateKeyFile(keyFileToSend)
  const sync = await readVaultSyncConfig(session)
  const metadata = await indexedDbEncryptedVaultStore.getMetadata()
  if (!sync || sync.baseUrl !== prepared.baseUrl || !metadata) {
    throw new Error(t('端末内の同期設定または利用者情報が一致しません。'))
  }
  if (metadata.organizationId !== session.identity.organizationId || metadata.userId !== session.identity.userId ||
      metadata.role !== session.identity.role || metadata.spaceIds.shared !== session.identity.spaceIds.shared ||
      metadata.spaceIds.personal !== session.identity.spaceIds.personal) {
    throw new Error(t('この端末の利用者の記録が、開いている金庫と合いません。'))
  }
  if (prepared.organizationId !== session.identity.organizationId || (!recovery && prepared.userId !== session.identity.userId) ||
      prepared.newDevice.deviceId.length === 0 || Date.parse(prepared.expiresAt) <= Date.now()) {
    throw new Error(t('端末追加の対象または有効期限が一致しません。'))
  }
  for (const kind of ['shared', 'personal'] as const) {
    if (sync.spaces[kind].payloadHash !== session[kind].envelope.payloadHash) {
      throw new Error(t('未同期の変更があります。先に同期してから端末を承認してください。'))
    }
  }
  const keyPair = prepared.active.keyPair
  if (!keyPair) throw new Error(t('端末追加の招待が終了しました。'))
  const client = new HttpDevicePairingClient(prepared.baseUrl)
  const status = await client.status(prepared.pairingId, sync.deviceToken)
  if (!matchesPairingStatus(status, prepared.active.invitation) ||
      (status.state !== 'joined' && !(status.state === 'approved' && prepared.submission)) ||
      status.recipientConfirmation !== prepared.recipientConfirmation ||
      status.newDevice?.publicKey !== prepared.newDevice.publicKey ||
      status.newDevice.deviceId !== prepared.newDevice.deviceId ||
      status.newDevice.deviceName !== prepared.newDevice.deviceName ||
      status.newDevice.signingPublicKey !== prepared.newDevice.signingPublicKey ||
      !prepared.active.keyPair) {
    throw new Error(t('照合した端末が変わりました。招待を発行し直してください。'))
  }
  if (prepared.submission) return client.approve(prepared.pairingId, sync.deviceToken, prepared.submission)
  const sharedSpaceId = session.identity.spaceIds.shared
  const recoverySpaces = recovery ? await Promise.all([
    new HttpEncryptedSyncTransport(prepared.baseUrl).pull(sharedSpaceId, sync.deviceToken),
    readManagedPersonalSpace(session, prepared.userId),
  ]) : null
  const deviceToken = prepared.mode === 'reconnect-current' ? sync.deviceToken : generateDeviceToken()
  if (recovery && sync.revocationHistoryOrigin &&
      await refreshOwnerRevocationTrust(session, AbortSignal.timeout(4_000))) {
    throw new Error(t('管理者の失効履歴を確認できないため、復旧を止めました。'))
  }
  const revocationHistoryHead = await readRevocationHistoryHead(session.identity.organizationId)
  const ordinaryEnvelope = (kind: 'shared' | 'personal') => {
    const base = sync.spaces[kind].baseEnvelope
    return base?.wrappedKeys.some((wrap) => wrap.recipientType === 'user' && wrap.recipientId === session.identity.userId)
      ? base : session[kind].envelope
  }
  const transfer: DeviceTransferV1 = {
    format: 'key-vault-device-transfer-plaintext' as const,
    version: 1 as const,
    syncBaseUrl: prepared.baseUrl,
    organizationId: session.identity.organizationId,
    userId: prepared.userId,
    ownerUserId: session.identity.ownerUserId,
    role: prepared.active.invitation.role,
    deviceId: prepared.newDevice.deviceId,
    deviceToken,
    spaces: recoverySpaces ? {
      shared: { spaceId: sharedSpaceId, revision: recoverySpaces[0].revision, envelope: recoverySpaces[0].envelope as VaultEnvelope },
      personal: { spaceId: recoverySpaces[1].id, revision: recoverySpaces[1].revision, envelope: recoverySpaces[1].envelope },
    } : {
      shared: {
        spaceId: session.identity.spaceIds.shared,
        revision: sync.spaces.shared.remoteRevision,
        envelope: ordinaryEnvelope('shared'),
      },
      personal: {
        spaceId: session.identity.spaceIds.personal,
        revision: sync.spaces.personal.remoteRevision,
        envelope: ordinaryEnvelope('personal'),
      },
    },
    ...(!recovery && metadata.wrappedManagementKey ? { wrappedManagementKey: metadata.wrappedManagementKey } : {}),
    ...(sync.ownerRotationSigner ? { ownerRotationSigner: sync.ownerRotationSigner } : {}),
    ...(revocationHistoryHead ? { revocationHistoryHead } : {}),
    ...(recovery && revocationHistoryHead && sync.revocationHistoryOrigin
      ? { revocationHistoryOrigin: sync.revocationHistoryOrigin } : {}),
    ...(keyFile ? { keyFile } : {}),
    issuedAt: new Date().toISOString(),
    expiresAt: prepared.expiresAt,
  }
  const deviceTokenHash = await hashDeviceToken(deviceToken)
  const recipientSigningKey = prepared.transcript.recipientSigningKey
  let deviceCertificate: PairingApprovalPayload['deviceCertificate']
  let recoveryApproval: PairingApprovalPayload['recoveryApproval']
  if (recovery) {
    const deviceId = await readBoundDeviceId(indexedDbDeviceLocalStore)
    const devices = await listOwnDevices(session)
    if (!deviceId || !recipientSigningKey || !devices.some((device) => device.current && device.id === deviceId && device.revokedAt === null)) {
      throw new Error(t('照合を承認する端末と署名鍵が一致しません。'))
    }
    const [deviceKey, transferFingerprint] = await Promise.all([
      recoveryDeviceKey(recipientSigningKey.publicKey),
      recoveryTransferKeyFingerprint(prepared.newDevice.publicKey),
    ])
    const { envelope, revision, spaceId } = transfer.spaces.shared
    const hasUserWrap = (vault: VaultEnvelope) => vault.wrappedKeys.some((wrap) =>
      wrap.recipientType === 'user' && wrap.recipientId === prepared.userId)
    const personal = transfer.spaces.personal
    if (!prepared.active.keyPair || !await confirmRecoveryWithHello?.(async (userKek) => {
      if (!prepared.active.keyPair) return false
      const recoverShared = !hasUserWrap(envelope)
      const recoverPersonal = !hasUserWrap(personal.envelope)
      if (!recoverShared && !recoverPersonal) return true
      const managementWrap = metadata.wrappedManagementKey
      if (!managementWrap) return false
      const managementKey = await unwrapOrganizationManagementKey(managementWrap, userKek, prepared.organizationId)
      const openCurrentDek = async (space: DeviceTransferV1['spaces']['shared']) => {
        const wrap = space.envelope.wrappedKeys.find(item =>
          item.recipientType === 'organization-management' && item.recipientId === prepared.organizationId)
        if (!wrap) throw new Error(t('会社管理鍵用の暗号ラップがありません。'))
        const dek = await unwrapSpaceKey(wrap, managementKey, space.envelope.vaultId)
        if (!await verifySyncRevision(dek, space.envelope, space.revision)) {
          dek.fill(0)
          throw new Error(t('復旧する金庫の版を確認できませんでした。'))
        }
        return dek
      }
      try {
        if (recoverPersonal) {
          const dek = await openCurrentDek(personal)
          let secret: Uint8Array | undefined
          try {
            const { staffRecovery } = await decryptVaultEnvelope(personal.envelope, dek)
            if (staffRecovery?.userWrap?.recipientType !== 'user' || staffRecovery.userWrap.recipientId !== prepared.userId) {
              throw new Error(t('このスタッフの鍵で現在の金庫を開けないため、復旧を止めました。'))
            }
            secret = fromBase64Url(staffRecovery.secret)
            transfer.recoveryPersonal = {
              credentialWrap: staffRecovery.userWrap,
              nextKeyWrap: await wrapSpaceKey(dek, secret, 'user', prepared.userId, personalRecoveryWrapContext(transfer)),
            }
          } finally {
            secret?.fill(0)
            dek.fill(0)
          }
        }
        if (recoverShared) {
          const dek = await openCurrentDek(transfer.spaces.shared)
          try {
            transfer.recoverySharedKey = await sealVaultRotationEnvelope(dek, recoverySharedDestination(transfer), prepared.newDevice.publicKey)
          } finally {
            dek.fill(0)
          }
        }
        return true
      } finally {
        managementKey.fill(0)
      }
    })) {
      throw new Error(t('端末の本人確認で復旧を承認できませんでした。'))
    }
    const now = Date.now()
    // Leave room for clock skew within the ten-minute server limit.
    const expiresAt = Math.min(Date.parse(prepared.expiresAt), now + 595_000)
    const sharedSpace = { id: spaceId, revision }
    if (!prepared.active.keyPair || expiresAt <= now) throw new Error(t('端末追加の招待が終了しました。'))
    const signature = await signWithEnrolledDeviceKey(indexedDbDeviceLocalStore, session.personal.dek, deviceId, recoveryApprovalBytes({
      organizationId: prepared.organizationId, pairingId: prepared.pairingId, userId: prepared.userId,
      devicePublicKeyFingerprint: deviceKey.fingerprint, transferPublicKeyFingerprint: transferFingerprint, expiresAt, sharedSpace,
    }))
    if (!signature) throw new Error(t('照合を承認する端末と署名鍵が一致しません。'))
    recoveryApproval = { expiresAt, signature, sharedSpace }
  } else if (prepared.mode === 'new-device' && recipientSigningKey) {
    const issuerDeviceId = await readBoundDeviceId(indexedDbDeviceLocalStore)
    if (issuerDeviceId) {
      const devices = await listOwnDevices(session)
      if (!devices.some((device) => device.current && device.revokedAt === null && device.id === issuerDeviceId)) {
        throw new Error(t('照合を承認する端末と署名鍵が一致しません。'))
      }
      let issuerSigningGeneration = 0
      const signature = await signWithEnrolledDeviceKey(indexedDbDeviceLocalStore, session.personal.dek, issuerDeviceId,
        (generation) => {
          issuerSigningGeneration = generation
          return useOnlyDeviceCertificateBytes({
            organizationId: prepared.organizationId, userId: prepared.userId, transferId: prepared.pairingId,
            issuerDeviceId, issuerSigningGeneration: generation, deviceId: prepared.newDevice.deviceId,
            signingGeneration: recipientSigningKey.generation, signingPublicKey: recipientSigningKey.publicKey,
          })
        })
      if (signature) deviceCertificate = { issuerSigningGeneration, signature }
    }
  }
  if (!prepared.active.keyPair || Date.parse(prepared.expiresAt) <= Date.now()) throw new Error(t('端末追加の招待が終了しました。'))
  const senderConfirmation = await signTransferConfirmation(prepared.active.secret, 'sender', prepared.transcript)
  const encryptedTransfer = await encryptConfirmedDeviceTransfer(
    transfer, keyPair, prepared.transcript, prepared.active.secret, prepared.recipientConfirmation,
  )
  if (!prepared.active.keyPair) throw new Error(t('端末追加の招待が終了しました。'))
  prepared.submission = { approverPublicKey: keyPair.publicKey, encryptedTransfer, deviceTokenHash, senderConfirmation,
    recipientConfirmation: prepared.recipientConfirmation, ...(deviceCertificate ? { deviceCertificate } : {}),
    ...(recoveryApproval ? { recoveryApproval } : {}) }
  const { role } = prepared.active.invitation
  if (recovery && recipientSigningKey && role !== 'owner') {
    // The code comparison above is the only proof of this key; later key rotations rely on it.
    await pinStaffRevocationKey(session, prepared.newDevice.deviceId,
      { userId: prepared.userId, role, publicKey: recipientSigningKey.publicKey })
  }
  return client.approve(prepared.pairingId, sync.deviceToken, prepared.submission)
}

export async function joinNewDevicePairing(input: {
  invitation: DevicePairingInvitationPackage
  secret: Uint8Array
  deviceName: string
  clientType: 'iphone' | 'ipad' | 'android' | 'desktop' | 'browser'
  deviceId?: string
}): Promise<PendingNewDevicePairing> {
  const { invitation } = input
  const deviceId = invitation.mode === 'reconnect-current' ? invitation.targetDeviceId : (input.deviceId ?? crypto.randomUUID())
  if (!deviceId) throw new Error(t('再接続対象の端末IDがありません。'))
  if (Date.parse(invitation.expiresAt) <= Date.now()) throw new Error(t('端末追加パッケージの有効期限が切れています。'))
  const secret = input.secret.slice()
  try {
    const keyPair = await generatePairingKeyPair()
    const enrolledKeyPair = invitation.mode === 'new-device'
      ? await crypto.subtle.generateKey('Ed25519', true, ['sign', 'verify']) : null
    const signingPublicKey = enrolledKeyPair
      ? toBase64Url(new Uint8Array(await crypto.subtle.exportKey('raw', enrolledKeyPair.publicKey))) : undefined
    const transcript = pairingTranscript(invitation, {
      deviceId, deviceName: input.deviceName, clientType: input.clientType, publicKey: keyPair.publicKey, signingPublicKey,
    })
    const recipientConfirmation = await signTransferConfirmation(secret, 'recipient', transcript)
    const comparisonCode = await pairingComparisonCode(transcript)
    const joined = await new HttpDevicePairingClient(invitation.syncBaseUrl).join({
      pairingId: invitation.pairingId, pairingCode: invitation.pairingCode, deviceId,
      deviceName: input.deviceName, clientType: input.clientType, newDevicePublicKey: keyPair.publicKey, recipientConfirmation,
      newDeviceSigningPublicKey: signingPublicKey,
    })
    if (joined.pairingId !== invitation.pairingId || joined.state !== 'joined' ||
        Date.parse(joined.expiresAt) !== Date.parse(invitation.expiresAt)) {
      throw new Error(t('端末追加の申請情報が一致しません。'))
    }
    return {
      baseUrl: invitation.syncBaseUrl, pairingId: invitation.pairingId, pairingCode: invitation.pairingCode,
      organizationId: invitation.organizationId, userId: invitation.userId, mode: invitation.mode,
      expiresAt: invitation.expiresAt, deviceId, keyPair, enrolledKeyPair, secret, transcript, comparisonCode,
    }
  } catch (error) {
    secret.fill(0)
    throw error
  }
}

/** Retrieves and authenticates the encrypted transfer without storing or acknowledging it. */
export async function receiveNewDeviceTransfer(
  pending: PendingNewDevicePairing,
): Promise<ReceivedNewDeviceTransfer> {
  if (Date.parse(pending.expiresAt) <= Date.now() || !pending.keyPair) throw new Error(t('端末追加の有効期限が切れています。'))
  const completion = await new HttpDevicePairingClient(pending.baseUrl).complete(pending.pairingId, pending.pairingCode)
  if (!pending.keyPair || completion.pairingId !== pending.pairingId || completion.state !== 'approved' ||
      completion.approverPublicKey !== pending.transcript.sender.publicKey ||
      completion.newDevicePublicKey !== pending.keyPair.publicKey ||
      completion.recovery !== pending.transcript.staffRecovery ||
      Date.parse(completion.expiresAt) !== pending.transcript.expiresAt || !completion.senderConfirmation) {
    throw new DevicePairingCryptoError(t('端末追加の承認情報が一致しません。'))
  }
  const transfer = await decryptConfirmedDeviceTransfer(
    completion.encryptedTransfer as EncryptedDeviceTransferV2, pending.keyPair,
    pending.transcript, pending.secret, completion.senderConfirmation,
  )
  if (pending.transcript.staffRecovery && (completion.recoverySharedSpace?.id !== transfer.spaces.shared.spaceId ||
      completion.recoverySharedSpace.revision !== transfer.spaces.shared.revision)) {
    throw new DevicePairingCryptoError(t('承認された共有金庫の版が一致しません。'))
  }
  if (!pending.keyPair) throw new Error(t('端末追加の招待が終了しました。'))
  const recoveryRecipient = transfer.recoverySharedKey ? pending.keyPair : undefined
  clearDevicePairingSecrets(pending)
  return { pending, transfer, recoveryRecipient }
}

export async function activateReceivedDeviceTransfer(
  received: ReceivedNewDeviceTransfer,
  passphrase: string,
  keyFileValue: unknown,
  comparisonConfirmed: boolean,
): Promise<{ session: VaultSession; entries: VaultEntry[] }> {
  if (!comparisonConfirmed) throw new Error(t('既存端末と接続先の6桁の番号が一致したことを確認してください。'))
  const { pending, transfer } = received
  const client = new HttpDevicePairingClient(pending.baseUrl)
  // A key file chosen on this device wins; otherwise use the one the approving device sent, if any.
  const keyFile = keyFileValue ?? transfer.keyFile
  if (keyFile === undefined || keyFile === null) throw new Error(t('元の key ファイルを選んでください。'))
  const enrolledKeyPair = pending.enrolledKeyPair
  if (pending.transcript.recipientSigningKey && !enrolledKeyPair) throw new Error(t('照合した端末の署名鍵が見つかりません。'))
  const unlocked = await unlockPairedDeviceTransfer(transfer, passphrase, keyFile, received.recoveryRecipient)
  const signer = new VaultSignerHolder()
  try {
    const remoteShared = transfer.recoverySharedKey ? transfer.spaces.shared.envelope : undefined
    const remotePersonal = transfer.recoveryPersonal ? transfer.spaces.personal.envelope : undefined
    const ownerRotationSigner = await verifyPairedVaultSyncBaseline(unlocked.session, transfer.ownerRotationSigner, remoteShared, remotePersonal)
    const previousHead = transfer.revocationHistoryHead ? await readRevocationHistoryHead(transfer.organizationId) : null
    if (transfer.revocationHistoryHead && previousHead &&
        (transfer.revocationHistoryHead.revision < previousHead.revision ||
          (transfer.revocationHistoryHead.revision === previousHead.revision &&
            transfer.revocationHistoryHead.hash !== previousHead.hash))) {
      throw new Error(t('端末間で失効履歴が一致しません。'))
    }
    if (enrolledKeyPair) {
      await prepareDeviceSigner(signer, indexedDbDeviceLocalStore, unlocked.session.personal.dek, pending.deviceId,
        () => pending.enrolledKeyPair === enrolledKeyPair && Date.now() < pending.transcript.expiresAt, enrolledKeyPair)
    }
    const confirmed = await client.acknowledge(pending.pairingId, pending.pairingCode, transfer.deviceToken)
    if (confirmed.pairingId !== pending.pairingId || confirmed.state !== 'completed' || confirmed.deviceId !== pending.deviceId) {
      throw new Error(t('端末追加の完了情報が一致しません。'))
    }
    if (transfer.revocationHistoryHead && transfer.revocationHistoryHead.revision !== previousHead?.revision) {
      await storeRevocationHistoryHead(previousHead, transfer.revocationHistoryHead)
    }
    const { recoverySharedKey: _shared, recoveryPersonal: _personal, ...localTransfer } = transfer
    await installPairedDeviceTransfer({ ...localTransfer, spaces: {
      shared: { ...transfer.spaces.shared, envelope: unlocked.session.shared.envelope },
      personal: { ...transfer.spaces.personal, envelope: unlocked.session.personal.envelope },
    } }, true)
    await storePairedVaultSyncConfig(transfer.syncBaseUrl, transfer.deviceToken, unlocked.session, ownerRotationSigner,
      remoteShared, remotePersonal, transfer.revocationHistoryOrigin)
    received.recoveryRecipient = undefined
    pending.enrolledKeyPair = null
    return unlocked
  } catch (error) {
    clearVaultSession(unlocked.session)
    throw error
  } finally {
    signer.clear()
  }
}
