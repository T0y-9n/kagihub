import { parseSyncUrl } from './syncUrl'
import {
  constantTimeEqual,
  canonicalPassphrase,
  deriveUserKekFromMetadata,
  encryptVaultDocument,
  fromBase64Url,
  generateDeviceToken,
  generatePairingKeyPair,
  generateSpaceDek,
  readKeyFileSecret,
  toBase64Url,
  unwrapSpaceKey,
  wrapSpaceKey,
  type PairingKeyPair,
  type VaultDocument,
  type VaultEnvelope,
} from '../core'
import {
  decryptConfirmedStaffProvisioningBundle,
  encryptConfirmedStaffProvisioningBundle,
  type EncryptedStaffProvisioningBundleV2,
} from '../core/staffProvisioning'
import {
  createTransferInviteSecret, signTransferConfirmation, transferConfirmationCode, transferTranscriptDigest,
  verifyTransferConfirmation, type TransferTranscript,
} from '../core/transferAuthentication'
import { VaultSignerHolder } from '../core/deviceIdentity'
import { matchesSignedEnvelope, withSyncRevision } from '../core/syncRevision'
import { prepareDeviceSigner } from '../core/deviceSigningKey'
import { indexedDbDeviceLocalStore } from '../storage/deviceLocalStore'
import { clearVaultSession, installPairedDeviceTransfer, unlockLocalManagementKey, unlockLocalVault, type VaultSession } from '../storage/vaultPersistence'
import type { VaultEntry } from '../features/vault/types'
import type { VerifiedOwnerRotationSigner } from '../core/vaultRotationRecord'
import { pinStaffRevocationKey, publishStaffRevocationKeys, readVaultSyncConfig, storePairedVaultSyncConfig, upgradeSyncedSpacesBeforeRewrap } from './vaultSync'
import { HttpEncryptedSyncTransport, SyncHttpError } from './syncClient'
import { registerAuthenticatedUseOnlyRoot } from './useOnlySync'
import { SyncStatusError } from './syncStatusError'
import { t } from '../i18n/translate.ts'
import { requestSignal, VAULT_TRANSFER_TIMEOUT_MS } from './requestTimeout'

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/iu
const CODE = /^[A-Za-z0-9_-]{43}$/u
const PUBLIC_KEY = /^[A-Za-z0-9_-]{87}$/u
const PACKAGE_KEYS = [
  'format', 'version', 'syncBaseUrl', 'organizationId', 'userId', 'ownerUserId',
  'ownerPublicKey', 'role', 'invitationId', 'invitationCode', 'expiresAt',
] as const

export type StaffProvisioningState = 'key-ready' | 'owner-provisioned' | 'staff-wrapped' | 'activated' | 'cancelled' | 'expired'
type StaffRole = 'manager' | 'member'
type StaffClientType = 'iphone' | 'ipad' | 'android' | 'desktop' | 'browser'

export interface StaffProvisioningInvitationPackage {
  format: 'key-vault-staff-invitation'; version: 2; syncBaseUrl: string; organizationId: string
  userId: string; invitationId: string; invitationCode: string; expiresAt: string
  ownerUserId: string; ownerPublicKey: string; role: StaffRole
}

interface StaffProvisioningSecrets {
  inviteSecret: Uint8Array
  keyPair: PairingKeyPair | null
  enrolledKeyPair?: CryptoKeyPair | null
}

export interface StaffProvisioningInvitation extends StaffProvisioningSecrets {
  invitation: StaffProvisioningInvitationPackage
  invitationId: string
}

function clearStaffTransportSecrets(state: StaffProvisioningSecrets): void {
  state.inviteSecret.fill(0)
  state.keyPair = null
}

export function clearStaffProvisioningSecrets(state: StaffProvisioningSecrets): void {
  clearStaffTransportSecrets(state)
  state.enrolledKeyPair = null
}

export interface StaffProvisioningStatus {
  protocolVersion: 2
  invitationId: string; state: StaffProvisioningState; organizationId: string; userId: string; expiresAt: string
  newDevice?: { deviceId: string; deviceName: string; clientType: StaffClientType; publicKey: string; staffSigningPublicKey?: string | null }
  recipientConfirmation?: string
  senderConfirmation?: string
  encryptedOwnerBundle?: EncryptedStaffProvisioningBundleV2
  sharedSpaceId?: string; expectedSharedRevision?: number; personalSpaceId?: string; sharedRevision?: number
}
export interface PendingStaffProvisioning extends StaffProvisioningSecrets {
  invitation: StaffProvisioningInvitationPackage; deviceId: string; provisioningToken: string
  transcript: TransferTranscript; confirmationCode: string
}

export interface StaffClaimAttempt {
  keyPair: PairingKeyPair
  enrolledKeyPair: CryptoKeyPair
  deviceId: string
  provisioningToken: string
}

export async function createStaffClaimAttempt(): Promise<StaffClaimAttempt> {
  const [keyPair, enrolledKeyPair] = await Promise.all([
    generatePairingKeyPair(), crypto.subtle.generateKey('Ed25519', true, ['sign', 'verify']),
  ])
  return { keyPair, enrolledKeyPair, deviceId: crypto.randomUUID(), provisioningToken: generateDeviceToken() }
}
export interface PreparedOwnerStaffProvisioning {
  transcript: TransferTranscript
  confirmationCode: string
}
export interface ReceivedStaffProvisioning {
  pending: PendingStaffProvisioning
  encryptedOwnerBundle: EncryptedStaffProvisioningBundleV2
  senderConfirmation: string
  submitted?: AwaitingStaffActivation
}
export interface AwaitingStaffActivation {
  pending: PendingStaffProvisioning
  identity: Pick<StaffProvisioningInvitationPackage, 'organizationId' | 'userId' | 'ownerUserId' | 'role'>
  sharedEnvelope: VaultEnvelope
  personalEnvelope: VaultEnvelope
  sharedRevision: number
  personalSpaceId: string
  ownerRotationSigner?: VerifiedOwnerRotationSigner
}

function inspectSyncUrl(value: string): { normalized: string; insecure: boolean } {
  const url = parseSyncUrl(value)
  if (url.username || url.password || url.search || url.hash || !['https:', 'http:'].includes(url.protocol)) {
    throw new Error(t('同期URLが正しくありません。'))
  }
  return {
    normalized: url.href.replace(/\/$/u, ''),
    insecure: url.protocol === 'http:' && !['localhost', '127.0.0.1'].includes(url.hostname),
  }
}

function baseUrl(value: string): string {
  const { normalized, insecure } = inspectSyncUrl(value)
  if (insecure) throw new Error(t('同期URLが正しくありません。'))
  return normalized
}
function endpoint(base: string, path: string): string { const root = baseUrl(base); return `${root.endsWith('/api') ? root : `${root}/api`}/v1${path}` }
async function request(base: string, path: string, authorization: string|undefined, init: RequestInit): Promise<Response> {
  const response = await fetch(endpoint(base,path), { ...init, redirect: 'error', signal: requestSignal(init.signal, VAULT_TRANSFER_TIMEOUT_MS), headers: { Accept:'application/json','Content-Type':'application/json',
    ...(authorization ? {Authorization:authorization}:{}), ...init.headers } })
  if (!response.ok) throw new SyncHttpError(response.status, t('スタッフ初回設定サーバーが受け付けませんでした ({status})', { status: response.status }))
  return response
}

export function inspectStaffProvisioningInvitation(value: unknown): {
  invitation: StaffProvisioningInvitationPackage
  insecure: boolean
} {
  if (!value || typeof value !== 'object' || Array.isArray(value)) throw new Error(t('スタッフ招待パッケージではありません。'))
  const item = value as Record<string,unknown>; const keys = Object.keys(item)
  if (keys.length !== PACKAGE_KEYS.length || keys.some((key)=>!(PACKAGE_KEYS as readonly string[]).includes(key)) ||
      item.format !== 'key-vault-staff-invitation' || item.version !== 2 || typeof item.syncBaseUrl !== 'string' ||
      typeof item.organizationId !== 'string' || !UUID.test(item.organizationId) || typeof item.userId !== 'string' || !UUID.test(item.userId) ||
      typeof item.ownerUserId !== 'string' || !UUID.test(item.ownerUserId) ||
      typeof item.ownerPublicKey !== 'string' || !PUBLIC_KEY.test(item.ownerPublicKey) ||
      (item.role !== 'member' && item.role !== 'manager') ||
      typeof item.invitationId !== 'string' || !UUID.test(item.invitationId) || typeof item.invitationCode !== 'string' || !CODE.test(item.invitationCode) ||
      typeof item.expiresAt !== 'string' || !Number.isFinite(Date.parse(item.expiresAt))) throw new Error(t('スタッフ招待パッケージの形式が正しくありません。'))
  const keyBytes = fromBase64Url(item.ownerPublicKey)
  if (keyBytes.length !== 65 || keyBytes[0] !== 4 || toBase64Url(keyBytes) !== item.ownerPublicKey) {
    throw new Error(t('スタッフ招待パッケージの形式が正しくありません。'))
  }
  const { normalized, insecure } = inspectSyncUrl(item.syncBaseUrl)
  return {
    insecure,
    invitation: {
      format: 'key-vault-staff-invitation', version: 2, syncBaseUrl: normalized, organizationId: item.organizationId,
      userId: item.userId, invitationId: item.invitationId, invitationCode: item.invitationCode,
      expiresAt: new Date(item.expiresAt).toISOString(), ownerUserId: item.ownerUserId, ownerPublicKey: item.ownerPublicKey, role: item.role,
    },
  }
}

export function parseStaffProvisioningInvitation(value: unknown): StaffProvisioningInvitationPackage {
  const { invitation, insecure } = inspectStaffProvisioningInvitation(value)
  if (insecure) throw new Error(t('同期URLが正しくありません。'))
  return invitation
}

export async function startStaffProvisioning(
  session: VaultSession,
  input: { email: string; displayName: string; role?: StaffRole },
): Promise<StaffProvisioningInvitation> {
  const sync = await readVaultSyncConfig(session)
  if (!sync || session.identity.role !== 'owner') throw new Error(t('管理者の同期済み端末が必要です。'))
  const keyPair = await generatePairingKeyPair()
  const response = await request(sync.baseUrl, '/owner/invitations', `Bearer ${sync.deviceToken}`, {
    method: 'POST', body: JSON.stringify({ ...input, protocolVersion: 2 }),
  })
  const result = await response.json() as { id: string; userId: string; code: string; expiresAt: string; protocolVersion: number }
  const invitation = parseStaffProvisioningInvitation({
    format: 'key-vault-staff-invitation', version: result.protocolVersion, syncBaseUrl: sync.baseUrl,
    organizationId: session.identity.organizationId, userId: result.userId, invitationId: result.id,
    invitationCode: result.code, expiresAt: result.expiresAt, ownerUserId: session.identity.ownerUserId,
    ownerPublicKey: keyPair.publicKey, role: input.role ?? 'member',
  })
  return { invitation, invitationId: invitation.invitationId, keyPair, inviteSecret: createTransferInviteSecret() }
}

export async function getStaffProvisioningStatus(session: VaultSession, invitationId: string): Promise<StaffProvisioningStatus> {
  const sync=await readVaultSyncConfig(session); if(!sync) throw new Error(t('同期設定がありません。'))
  const response = await request(sync.baseUrl,`/owner/staff-provisioning/${encodeURIComponent(invitationId)}`,`Bearer ${sync.deviceToken}`,{method:'GET'})
  return requireStaffStatus(await response.json() as StaffProvisioningStatus)
}

function requireStaffStatus(status: StaffProvisioningStatus): StaffProvisioningStatus {
  if (status.protocolVersion !== 2) throw new Error(t('このサーバーは新しいスタッフ招待方式に対応していません。'))
  if (status.state === 'cancelled') throw new SyncStatusError('claimed-elsewhere', t('招待が他で使われた可能性があります。新しいスタッフ招待を発行してください。'))
  if (status.state === 'expired') throw new Error(t('スタッフ招待の有効期限が切れています。'))
  return status
}

function staffTranscript(invitation: StaffProvisioningInvitationPackage, device: NonNullable<StaffProvisioningStatus['newDevice']>): TransferTranscript {
  return {
    version: invitation.version, purpose: 'staff-provisioning', syncBaseUrl: invitation.syncBaseUrl,
    transferId: invitation.invitationId, organizationId: invitation.organizationId,
    sender: { userId: invitation.ownerUserId, role: 'owner', publicKey: invitation.ownerPublicKey },
    recipient: { userId: invitation.userId, role: invitation.role, publicKey: device.publicKey, deviceId: device.deviceId },
    expiresAt: Date.parse(invitation.expiresAt), recipientDeviceName: device.deviceName,
    ...(device.staffSigningPublicKey == null ? {} : {
      recipientSigningKey: { publicKey: device.staffSigningPublicKey, generation: 1 },
    }),
  }
}

function assertMatchingStatus(status: StaffProvisioningStatus, invitation: StaffProvisioningInvitationPackage): void {
  if (status.invitationId !== invitation.invitationId || status.organizationId !== invitation.organizationId ||
      status.userId !== invitation.userId || Date.parse(status.expiresAt) !== Date.parse(invitation.expiresAt)) {
    throw new Error(t('スタッフ招待と中継の取引情報が一致しません。'))
  }
}

async function verifyStaffRecipient(session: VaultSession, active: StaffProvisioningInvitation) {
  const { invitation, inviteSecret } = active
  const status = await getStaffProvisioningStatus(session, invitation.invitationId)
  assertMatchingStatus(status, invitation)
  if (status.state !== 'key-ready' || !status.newDevice || !status.recipientConfirmation || !active.keyPair) {
    throw new SyncStatusError('waiting', t('スタッフ端末の受取申請を待っています。'))
  }
  const transcript = staffTranscript(invitation, status.newDevice)
  if (!await verifyTransferConfirmation(inviteSecret, 'recipient', transcript, status.recipientConfirmation)) {
    throw new Error(t('スタッフ端末の照合に失敗しました。新しい招待を発行してください。'))
  }
  return { transcript, confirmation: status.recipientConfirmation }
}

export async function prepareOwnerStaffProvisioning(
  session: VaultSession, active: StaffProvisioningInvitation,
): Promise<PreparedOwnerStaffProvisioning> {
  const { transcript } = await verifyStaffRecipient(session, active)
  return { transcript, confirmationCode: await transferConfirmationCode(transcript) }
}

export async function approveStaffProvisioning(
  prepared: PreparedOwnerStaffProvisioning, session: VaultSession, active: StaffProvisioningInvitation,
  confirmed: boolean, passphrase: string, keyFileValue: unknown,
): Promise<void> {
  if (!confirmed) throw new Error(t('両端末の照合番号を見比べてください。'))
  const sync = await readVaultSyncConfig(session)
  if (!sync || session.identity.role !== 'owner' || baseUrl(sync.baseUrl) !== active.invitation.syncBaseUrl ||
      session.identity.organizationId !== active.invitation.organizationId ||
      session.identity.ownerUserId !== active.invitation.ownerUserId || !active.keyPair) {
    throw new Error(t('招待を発行した管理者の端末が必要です。'))
  }
  const { transcript, confirmation } = await verifyStaffRecipient(session, active)
  if (toBase64Url(await transferTranscriptDigest(transcript)) !== toBase64Url(await transferTranscriptDigest(prepared.transcript))) {
    throw new Error(t('スタッフ端末の確認情報が変わりました。'))
  }
  if(sync.spaces.shared.payloadHash!==session.shared.envelope.payloadHash) throw new Error(t('共有金庫を先に同期してください。'))
  const { invitation, keyPair, inviteSecret } = active
  if (!keyPair) throw new Error(t('招待の有効期限が切れているか、取り消されました。'))
  const omk=await unlockLocalManagementKey(passphrase,keyFileValue); const personalDek=generateSpaceDek()
  const personalSpaceId=crypto.randomUUID(); const personalVaultId=crypto.randomUUID()
  try {
    const { spaces } = await upgradeSyncedSpacesBeforeRewrap(session, ['shared'])
    const managementWrappedKey=await wrapSpaceKey(personalDek,omk,'organization-management',session.identity.organizationId,personalVaultId)
    const sharedEnvelope = spaces.shared.baseEnvelope
    if (!sharedEnvelope) throw new Error(t('共有金庫を先に同期してください。'))
    const bundle={format:'key-vault-staff-provisioning-plaintext' as const,version:1 as const,organizationId:invitation.organizationId,
      userId:invitation.userId,ownerUserId:invitation.ownerUserId,role:invitation.role,
      ...(sync.ownerRotationSigner ? { ownerRotationSigner: sync.ownerRotationSigner } : {}),
      shared:{spaceId:session.identity.spaceIds.shared,revision:spaces.shared.remoteRevision,envelope:sharedEnvelope,dek:toBase64Url(session.shared.dek)},
      personal:{spaceId:personalSpaceId,vaultId:personalVaultId,managementWrappedKey,dek:toBase64Url(personalDek)},
      issuedAt:new Date().toISOString(),expiresAt:invitation.expiresAt}
    const { recipientSigningKey } = transcript
    if (recipientSigningKey && transcript.recipient.deviceId) {
      await pinStaffRevocationKey(session, transcript.recipient.deviceId, {
        userId: transcript.recipient.userId, role: invitation.role, publicKey: recipientSigningKey.publicKey,
      })
      await registerAuthenticatedUseOnlyRoot(session, omk, {
        organizationId: transcript.organizationId, userId: transcript.recipient.userId,
        deviceId: transcript.recipient.deviceId, signingGeneration: recipientSigningKey.generation,
        signingPublicKey: recipientSigningKey.publicKey,
      })
    }
    const encryptedOwnerBundle = await encryptConfirmedStaffProvisioningBundle(bundle, keyPair, transcript, inviteSecret, confirmation)
    const senderConfirmation = await signTransferConfirmation(inviteSecret, 'sender', transcript)
    if (!active.keyPair || transcript.expiresAt <= Date.now()) throw new Error(t('スタッフ招待が終了しました。'))
    await request(sync.baseUrl,`/owner/staff-provisioning/${encodeURIComponent(invitation.invitationId)}/provision`,`Bearer ${sync.deviceToken}`,{
      method:'POST',body:JSON.stringify({protocolVersion:2,ownerPublicKey:keyPair.publicKey,encryptedOwnerBundle,
        recipientConfirmation:confirmation,senderConfirmation,sharedSpaceId:bundle.shared.spaceId,
        expectedSharedRevision:bundle.shared.revision,personalSpaceId,personalManagementWrappedKey:managementWrappedKey}),
    })
    clearStaffProvisioningSecrets(active)
  } finally {omk.fill(0);personalDek.fill(0)}
}

export async function finalizeStaffProvisioning(session: VaultSession, invitationId: string): Promise<void> {
  const sync = await readVaultSyncConfig(session)
  if (!sync) throw new Error(t('同期設定がありません。'))
  await request(sync.baseUrl, `/owner/staff-provisioning/${encodeURIComponent(invitationId)}/finalize`,
    `Bearer ${sync.deviceToken}`, { method: 'POST', body: '{}' })
  // The device may register its key when it first opens the vault.
  await publishStaffRevocationKeys(session, AbortSignal.timeout(4_000)).catch(() => undefined)
}

export async function claimStaffProvisioning(invitationValue:unknown,inviteSecret:Uint8Array,
  input:{deviceName:string;clientType:StaffClientType}, attempt:StaffClaimAttempt):Promise<PendingStaffProvisioning>{
  const invitation=parseStaffProvisioningInvitation(invitationValue);if(Date.parse(invitation.expiresAt)<=Date.now())throw new Error(t('スタッフ招待の有効期限が切れています。'))
  const { keyPair, enrolledKeyPair, deviceId, provisioningToken } = attempt
  const staffSigningPublicKey = toBase64Url(new Uint8Array(await crypto.subtle.exportKey('raw', enrolledKeyPair.publicKey)))
  const transcript = staffTranscript(invitation, { deviceId, deviceName: input.deviceName, clientType: input.clientType,
    publicKey: keyPair.publicKey, staffSigningPublicKey })
  const recipientConfirmation = await signTransferConfirmation(inviteSecret, 'recipient', transcript)
  const response=await request(invitation.syncBaseUrl,`/invitations/${encodeURIComponent(invitation.invitationCode)}/claim`,undefined,
    {method:'POST',body:JSON.stringify({protocolVersion:2,invitationId:invitation.invitationId,deviceId,deviceName:input.deviceName,
      clientType:input.clientType,staffPublicKey:keyPair.publicKey,staffSigningPublicKey,recipientConfirmation,provisioningToken})})
  const value=await response.json() as StaffProvisioningStatus & {provisioningToken:string;role:StaffRole;ownerUserId:string;deviceId:string}
  assertMatchingStatus(requireStaffStatus(value), invitation)
  if (value.role !== invitation.role || value.ownerUserId !== invitation.ownerUserId || value.deviceId !== deviceId ||
      value.state !== 'key-ready' || value.provisioningToken !== provisioningToken) throw new Error(t('スタッフ招待への応答が一致しません。'))
  return {invitation,deviceId,provisioningToken,keyPair,enrolledKeyPair,inviteSecret,transcript,
    confirmationCode:await transferConfirmationCode(transcript)}
}
async function staffStatus(pending:PendingStaffProvisioning):Promise<StaffProvisioningStatus>{
  const { invitation } = pending
  const response = await request(invitation.syncBaseUrl,`/staff-provisioning/${encodeURIComponent(invitation.invitationId)}`,
    `Provisioning ${pending.provisioningToken}`,{method:'GET'})
  const status = requireStaffStatus(await response.json() as StaffProvisioningStatus)
  assertMatchingStatus(status, invitation)
  return status
}

export async function receiveStaffProvisioning(pending:PendingStaffProvisioning):Promise<ReceivedStaffProvisioning>{
  const status=await staffStatus(pending)
  if(status.state!=='owner-provisioned')throw new SyncStatusError('waiting', t('管理者の暗号化準備を待っています。'))
  if (!status.encryptedOwnerBundle || status.encryptedOwnerBundle.version !== 2 || !status.senderConfirmation ||
      !await verifyTransferConfirmation(pending.inviteSecret, 'sender', pending.transcript, status.senderConfirmation)) {
    throw new Error(t('管理者端末の照合に失敗しました。'))
  }
  return {pending,encryptedOwnerBundle:status.encryptedOwnerBundle,senderConfirmation:status.senderConfirmation}
}

async function sendStaffWrappedProvisioning(candidate: AwaitingStaffActivation): Promise<AwaitingStaffActivation> {
  const { pending, sharedEnvelope, personalEnvelope } = candidate
  const { invitation, provisioningToken } = pending
  if (!pending.keyPair || pending.transcript.expiresAt <= Date.now()) throw new Error(t('スタッフ招待が終了しました。'))
  try {
    await request(invitation.syncBaseUrl, `/staff-provisioning/${encodeURIComponent(invitation.invitationId)}/wrapped`,
      `Provisioning ${provisioningToken}`, { method: 'POST', body: JSON.stringify({ sharedEnvelope, personalEnvelope }) })
  } catch (error) {
    const uncertain = error instanceof TypeError ||
      (error instanceof SyncHttpError && (error.status === 409 || error.status >= 500))
    if (sharedEnvelope.formatVersion !== 2 || !uncertain) throw error
    const status = await staffStatus(pending).catch(() => undefined)
    if (status?.state !== 'staff-wrapped' && status?.state !== 'activated') {
      if (status?.state === 'owner-provisioned' && error instanceof SyncHttpError && error.status === 409) {
        throw new Error(t('共有金庫が更新されました。管理者に招待の再発行を依頼してください。'))
      }
      throw error
    }
  }
  clearStaffTransportSecrets(pending)
  return candidate
}

export async function returnStaffWrappedProvisioning(received:ReceivedStaffProvisioning,passphrase:string,keyFileValue:unknown,confirmed:boolean):Promise<AwaitingStaffActivation>{
  if(!confirmed)throw new Error(t('両端末の照合番号が一致したことを確認してください。'));const {pending}=received
  if (!pending.keyPair) throw new Error(t('スタッフ招待が終了しました。'))
  const bundle = await decryptConfirmedStaffProvisioningBundle(received.encryptedOwnerBundle, pending.keyPair,
    pending.transcript, pending.inviteSecret, received.senderConfirmation)
  const sharedDek = fromBase64Url(bundle.shared.dek)
  const personalDek = fromBase64Url(bundle.personal.dek)
  let keySecret: Uint8Array | undefined
  let userKek: Uint8Array | undefined
  try {
    keySecret = await readKeyFileSecret(keyFileValue)
    userKek = await deriveUserKekFromMetadata(canonicalPassphrase(passphrase),keySecret,bundle.shared.envelope.kdf)
    if (received.submitted) {
      const candidate = received.submitted
      const ownWrap = candidate.personalEnvelope.wrappedKeys.find(({ recipientType, recipientId }) =>
        recipientType === 'user' && recipientId === bundle.userId)
      if (!ownWrap) throw new Error(t('送信済みの本人用の鍵が見つかりません。'))
      const previousDek = await unwrapSpaceKey(ownWrap, userKek, candidate.personalEnvelope.vaultId)
      try {
        if (!constantTimeEqual(previousDek, personalDek)) throw new Error(t('送信済みの本人用の鍵が一致しません。'))
      } finally {
        previousDek.fill(0)
      }
      return await sendStaffWrappedProvisioning(candidate)
    }
    const sharedUserWrap=await wrapSpaceKey(sharedDek,userKek,'user',bundle.userId,bundle.shared.envelope.vaultId);const personalUserWrap=await wrapSpaceKey(personalDek,userKek,'user',bundle.userId,bundle.personal.vaultId)
    const formatVersion = bundle.shared.envelope.formatVersion
    const sharedRevision = bundle.shared.revision + 1
    const sharedWithNewWrap={...bundle.shared.envelope,wrappedKeys:[...bundle.shared.envelope.wrappedKeys.filter((item)=>!(item.recipientType==='user'&&item.recipientId===bundle.userId)),sharedUserWrap]}
    const now=new Date().toISOString();const document:VaultDocument={schemaVersion:1,vaultId:bundle.personal.vaultId,spaceId:bundle.personal.spaceId,name:t('個人保管庫'),createdAt:now,updatedAt:now,entries:[],tombstones:[],changes:[],settings:{}}
    const initialPersonal=await encryptVaultDocument(document,personalDek,[personalUserWrap,bundle.personal.managementWrappedKey],bundle.shared.envelope.kdf,formatVersion)
    const [sharedEnvelope, personalEnvelope] = formatVersion === 2
      ? await Promise.all([withSyncRevision(sharedDek, sharedWithNewWrap, sharedRevision), withSyncRevision(personalDek, initialPersonal, 1)])
      : [sharedWithNewWrap, initialPersonal]
    const { organizationId, userId, ownerUserId, role } = bundle
    const candidate = {
      pending, identity: { organizationId, userId, ownerUserId, role },
      sharedEnvelope, personalEnvelope, sharedRevision, personalSpaceId: bundle.personal.spaceId,
      ownerRotationSigner: bundle.ownerRotationSigner,
    }
    if (formatVersion === 2) received.submitted = candidate
    return await sendStaffWrappedProvisioning(candidate)
  }finally{sharedDek.fill(0);personalDek.fill(0);keySecret?.fill(0);userKek?.fill(0)}
}

export async function activateStaffProvisioning(awaiting:AwaitingStaffActivation,passphrase:string,keyFileValue:unknown):Promise<{session:VaultSession;entries:VaultEntry[]}>{
  const status=await staffStatus(awaiting.pending);if(status.state!=='activated')throw new SyncStatusError('waiting', t('管理者の最終確定を待っています。'))
  const p=awaiting.pending
  const enrolledKeyPair = p.enrolledKeyPair
  if (!enrolledKeyPair) throw new Error(t('照合した端末の署名鍵が見つかりません。'))
  const authenticated = awaiting.sharedEnvelope.formatVersion === 2
  if (authenticated) {
    const transport = new HttpEncryptedSyncTransport(p.invitation.syncBaseUrl)
    await Promise.all([awaiting.sharedEnvelope, awaiting.personalEnvelope].map(async (expected) => {
      const remote = await transport.pull(expected.spaceId, p.provisioningToken)
      if (remote.revision !== expected.syncRevision?.revision || remote.payloadHash !== expected.payloadHash ||
          !await matchesSignedEnvelope(remote.envelope, expected)) {
        throw new Error(t('スタッフ招待で確定した金庫を確認できませんでした。'))
      }
    }))
  }
  // Saving the vault is the point of no return: the server has already activated this device and the
  // invitation cannot be used again. The deadline and a withdrawal by the screen count only before it.
  if (p.enrolledKeyPair !== enrolledKeyPair) throw new Error(t('スタッフ招待が終了しました。'))
  if (Date.now() >= p.transcript.expiresAt) throw new Error(t('スタッフ招待の有効期限が切れています。'))
  const deviceToken = p.provisioningToken
  await installPairedDeviceTransfer({format:'key-vault-device-transfer-plaintext',version:1,syncBaseUrl:p.invitation.syncBaseUrl,
    ...awaiting.identity,deviceId:p.deviceId,deviceToken,
    spaces:{shared:{spaceId:awaiting.sharedEnvelope.spaceId,revision:awaiting.sharedRevision,envelope:awaiting.sharedEnvelope},personal:{spaceId:awaiting.personalSpaceId,revision:1,envelope:awaiting.personalEnvelope}},issuedAt:new Date(Date.parse(p.invitation.expiresAt)-15*60_000).toISOString(),expiresAt:p.invitation.expiresAt}, authenticated)
  const unlocked = await unlockLocalVault(passphrase, keyFileValue)
  const signer = new VaultSignerHolder()
  try {
    await prepareDeviceSigner(signer, indexedDbDeviceLocalStore, unlocked.session.personal.dek, p.deviceId,
      () => true, enrolledKeyPair)
    await storePairedVaultSyncConfig(p.invitation.syncBaseUrl, deviceToken, unlocked.session, awaiting.ownerRotationSigner)
    clearStaffProvisioningSecrets(p)
    return unlocked
  } catch (error) {
    clearVaultSession(unlocked.session)
    throw error
  } finally {
    signer.clear()
  }
}
