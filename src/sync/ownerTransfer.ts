import { parseSyncUrl } from './syncUrl'
import {
  decryptConfirmedOwnerTransferBundle,
  encryptConfirmedOwnerTransferBundle,
  fromBase64Url,
  generatePairingKeyPair,
  userKdfForEnvelope,
  toBase64Url,
  type EncryptedOwnerTransferBundleV2,
  type PairingKeyPair,
} from '../core'
import { projectVerifiedEd25519Raw32, readDeviceSigningPublicKey, signWithEnrolledDeviceKey } from '../core/deviceSigningKey'
import { indexedDbDeviceLocalStore } from '../storage/deviceLocalStore'
import { useOnlyTrustCheckpoint } from '../storage/encryptedVaultStore'
import { deriveVerifiedLocalUserKek, unlockLocalManagementKey, type VaultSession } from '../storage/vaultPersistence'
import { ensureOwnerRevocationCheckpoint, publishStaffRevocationKeys, readVaultSyncConfig, refreshOwnerRevocationTrust,
  signHistoryOperation } from './vaultSync'
import { confirmedDeviceKeysForSuccessor, isConfirmedDevice, listedRotationDevices } from './confirmedDeviceKeys'
import { listOwnDevices } from './ownerAdministration'
import { SyncHttpError } from './syncClient'
import { registerVaultRecipientKey } from './vaultRecipientKeyRegistration'
import { prepareOrganizationKeyRotation } from './organizationKeyRotation'
import { ownerRotationApprovalBytes } from '../core/ownerRotationApproval'
import { assertOwnerRotationSigner, sameVaultRotationSigner, vaultRotationHash, vaultRotationRecordBytes,
  type VerifiedOwnerRotationSigner } from '../core/vaultRotationRecord'
import { verifyUseOnlyDeviceSignature } from '../core/useOnlyRecipientTrust'

import { createTransferInviteSecret, signTransferConfirmation, transferConfirmationCode,
  verifyTransferConfirmation, type TransferTranscript } from '../core/transferAuthentication'
import { SyncStatusError } from './syncStatusError'
import { t } from '../i18n/translate.ts'
import { requestSignal, VAULT_TRANSFER_TIMEOUT_MS } from './requestTimeout'

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/iu
const CODE = /^[A-Za-z0-9_-]{43}$/u
const PACKAGE_KEYS = ['format', 'version', 'syncBaseUrl', 'organizationId', 'oldOwnerUserId', 'targetUserId',
  'transferId', 'transferCode', 'expiresAt', 'ownerPublicKey', 'inviteSecret'] as const

export type OwnerTransferState = 'pending' | 'target-ready' | 'owner-provisioned' | 'target-wrapped' |
  'completed' | 'cancelled' | 'expired'
export interface OwnerTransferPackageV2 {
  format: 'key-vault-owner-transfer'; version: 2; syncBaseUrl: string; organizationId: string
  oldOwnerUserId: string; targetUserId: string; transferId: string; transferCode: string; expiresAt: string
  ownerPublicKey: string; inviteSecret: string
}
interface RotationCandidate {
  record: string
  signature: string
  rotationDigest: string
}

export interface OwnerTransferStatus {
  transferId: string; state: OwnerTransferState; organizationId: string; oldOwnerUserId: string
  targetUserId: string; expiresAt: string; targetPublicKey?: string; ownerPublicKey?: string
  targetDeviceId?: string; targetDeviceName?: string; recipientConfirmation?: string; senderConfirmation?: string
  targetSigningKey?: NonNullable<TransferTranscript['recipientSigningKey']>
  encryptedOwnerBundle?: EncryptedOwnerTransferBundleV2; rotationCandidate?: RotationCandidate
}
type OwnerTransferInvitation = Omit<OwnerTransferPackageV2, 'inviteSecret'>
export interface ActiveOwnerTransfer {
  transfer: OwnerTransferInvitation
  secret: Uint8Array
  keyPair: PairingKeyPair | null
}
export interface PendingOwnerTransfer extends Omit<ActiveOwnerTransfer, 'keyPair'> {
  keyPair: PairingKeyPair
  transcript: TransferTranscript
  comparisonCode: string
}
interface Submission {
  encryptedOwnerBundle: EncryptedOwnerTransferBundleV2
  senderConfirmation: string
}
export interface PreparedOwnerTransfer {
  active: ActiveOwnerTransfer
  transcript: TransferTranscript
  recipientConfirmation: string
  comparisonCode: string
  submission?: Submission
}
export interface ReceivedOwnerTransfer {
  pending: PendingOwnerTransfer
  encryptedOwnerBundle: EncryptedOwnerTransferBundleV2
  senderConfirmation: string
  candidate?: { body: string; digest: string }
}
export interface AwaitingOwnerTransferActivation { transferId: string }

function baseUrl(value: string): string {
  const url = parseSyncUrl(value)
  if (url.username || url.password || url.search || url.hash ||
      (url.protocol !== 'https:' && !['localhost', '127.0.0.1'].includes(url.hostname))) throw new Error(t('同期URLが正しくありません。'))
  return url.href.replace(/\/$/u, '')
}
function endpoint(base: string, path: string): string {
  const root = baseUrl(base); return `${root.endsWith('/api') ? root : `${root}/api`}/v1${path}`
}
async function request(base: string, path: string, token: string, init: RequestInit): Promise<Response> {
  const response = await fetch(endpoint(base, path), { ...init, signal: requestSignal(init.signal, VAULT_TRANSFER_TIMEOUT_MS), headers: { Accept: 'application/json',
    'Content-Type': 'application/json', Authorization: `Bearer ${token}`, ...init.headers } })
  if (!response.ok) throw new SyncHttpError(response.status, t('管理者移譲サーバーが受け付けませんでした ({status})', { status: response.status }))
  return response
}

function canonicalBytes(value: unknown, size: number): value is string {
  if (typeof value !== 'string' || !/^[A-Za-z0-9_-]+$/u.test(value)) return false
  const bytes = fromBase64Url(value)
  try { return bytes.length === size && toBase64Url(bytes) === value }
  finally { bytes.fill(0) }
}

export function parseOwnerTransferPackage(value: unknown): OwnerTransferPackageV2 {
  if (!value || typeof value !== 'object' || Array.isArray(value)) throw new Error(t('管理者移譲パッケージではありません。'))
  const item = value as Record<string, unknown>; const keys = Object.keys(item)
  if (keys.length !== PACKAGE_KEYS.length || keys.some((key) => !(PACKAGE_KEYS as readonly string[]).includes(key)) ||
      item.format !== 'key-vault-owner-transfer' || item.version !== 2 || typeof item.syncBaseUrl !== 'string' ||
      ![item.organizationId, item.oldOwnerUserId, item.targetUserId, item.transferId].every((id) => typeof id === 'string' && UUID.test(id)) ||
      typeof item.transferCode !== 'string' || !CODE.test(item.transferCode) || typeof item.expiresAt !== 'string' ||
      !Number.isFinite(Date.parse(item.expiresAt)) || !canonicalBytes(item.inviteSecret, 16) ||
      !canonicalBytes(item.ownerPublicKey, 65) || fromBase64Url(item.ownerPublicKey)[0] !== 4) throw new Error(t('管理者移譲パッケージの形式が正しくありません。'))
  return { format: 'key-vault-owner-transfer', version: 2, syncBaseUrl: baseUrl(item.syncBaseUrl),
    organizationId: item.organizationId as string, oldOwnerUserId: item.oldOwnerUserId as string,
    targetUserId: item.targetUserId as string, transferId: item.transferId as string,
    transferCode: item.transferCode, expiresAt: new Date(item.expiresAt).toISOString(),
    ownerPublicKey: item.ownerPublicKey, inviteSecret: item.inviteSecret }
}

async function sync(session: VaultSession) {
  const config = await readVaultSyncConfig(session); if (!config) throw new Error(t('同期設定がありません。')); return config
}

export function clearOwnerTransferSecrets(state: ActiveOwnerTransfer): void {
  state.secret.fill(0)
  state.keyPair = null
}

export async function startOwnerTransfer(session: VaultSession, targetUserId: string): Promise<ActiveOwnerTransfer> {
  if (session.identity.role !== 'owner' || session.identity.userId !== session.identity.ownerUserId) throw new Error(t('管理者端末でのみ操作できます。'))
  const config = await sync(session)
  if (!config.ownerRotationSigner) throw new Error(t('同期設定で管理者署名鍵の指紋を照合してください。'))
  assertOwnerRotationSigner(config.ownerRotationSigner, session.identity)
  const current = (await listOwnDevices(session)).find(device => device.current && !device.revokedAt)
  if (current?.id !== config.ownerRotationSigner.deviceId) {
    throw new Error(t('照合済みの管理者署名鍵を持つ端末から移譲を開始してください。'))
  }
  await assertLocalTransferSigner(config.ownerRotationSigner)
  const keyPair = await generatePairingKeyPair()
  const response = await request(config.baseUrl, '/owner/transfer', config.deviceToken,
    { method: 'POST', body: JSON.stringify({ targetUserId, ownerPublicKey: keyPair.publicKey }) })
  const result = await response.json() as Record<string, unknown>
  const secret = createTransferInviteSecret()
  try {
    const { inviteSecret, ...transfer } = parseOwnerTransferPackage({ format: 'key-vault-owner-transfer', version: 2,
      syncBaseUrl: config.baseUrl, organizationId: result.organizationId, oldOwnerUserId: result.oldOwnerUserId,
      targetUserId: result.targetUserId, transferId: result.transferId, transferCode: result.transferCode,
      expiresAt: result.expiresAt, ownerPublicKey: keyPair.publicKey, inviteSecret: toBase64Url(secret) })
    if (transfer.organizationId !== session.identity.organizationId || transfer.oldOwnerUserId !== session.identity.userId ||
        transfer.targetUserId !== targetUserId) throw new Error(t('管理者移譲の利用者情報が一致しません。'))
    return { transfer, keyPair, secret }
  } catch (error) {
    secret.fill(0)
    throw error
  }
}

export async function getOwnerTransferStatus(session: VaultSession, transferId: string): Promise<OwnerTransferStatus> {
  const config = await sync(session)
  return (await request(config.baseUrl, `/owner/transfer/${encodeURIComponent(transferId)}`, config.deviceToken,
    { method: 'GET' })).json() as Promise<OwnerTransferStatus>
}

function ownerTranscript(transfer: OwnerTransferInvitation, publicKey: string, deviceId: string,
  deviceName: string, recipientSigningKey: OwnerTransferStatus['targetSigningKey']): TransferTranscript {
  return {
    version: 2, purpose: 'owner-transfer', syncBaseUrl: transfer.syncBaseUrl,
    transferId: transfer.transferId, organizationId: transfer.organizationId, expiresAt: Date.parse(transfer.expiresAt),
    sender: { userId: transfer.oldOwnerUserId, role: 'owner', publicKey: transfer.ownerPublicKey },
    recipient: { userId: transfer.targetUserId, role: 'new-owner', publicKey, deviceId },
    recipientDeviceName: deviceName,
    recipientSigningKey,
  }
}

export async function joinOwnerTransfer(packageValue: unknown, session: VaultSession): Promise<PendingOwnerTransfer> {
  const { inviteSecret, ...transfer } = parseOwnerTransferPackage(packageValue)
  const config = await sync(session)
  if (Date.parse(transfer.expiresAt) <= Date.now()) throw new Error(t('管理者移譲の有効期限が切れています。'))
  if (session.identity.organizationId !== transfer.organizationId || session.identity.userId !== transfer.targetUserId ||
      session.identity.ownerUserId !== transfer.oldOwnerUserId || baseUrl(config.baseUrl) !== transfer.syncBaseUrl) {
    throw new Error(t('この端末は管理者移譲の対象ではありません。'))
  }
  const keyPair = await generatePairingKeyPair()
  const current = (await listOwnDevices(session)).find(device => device.current && !device.revokedAt)
  if (!current) throw new Error(t('同期先に登録されたこの端末を確認できません。'))
  const deviceId = current.id
  const deviceName = current.name.trim().slice(0, 96) || t('この端末')
  const signing = await readDeviceSigningPublicKey(indexedDbDeviceLocalStore, deviceId)
  if (signing.keyGeneration !== 1) throw new Error(t('この端末の移譲用の署名鍵を確認できません。'))
  await registerVaultRecipientKey(session, signing, AbortSignal.timeout(15_000))
  const targetSigningKey = { keyId: signing.signingKeyId, generation: signing.keyGeneration,
    publicKey: projectVerifiedEd25519Raw32(signing.publicKeyBase64Url) }
  const transcript = ownerTranscript(transfer, keyPair.publicKey, deviceId, deviceName, targetSigningKey)
  const secret = fromBase64Url(inviteSecret)
  try {
    const recipientConfirmation = await signTransferConfirmation(secret, 'recipient', transcript)
    const comparisonCode = await transferConfirmationCode(transcript)
    const path = `/owner-transfer/${encodeURIComponent(transfer.transferId)}/join`
    const init = { method: 'POST', body: JSON.stringify({ transferCode: transfer.transferCode,
      targetPublicKey: keyPair.publicKey, targetDeviceId: deviceId, targetDeviceName: deviceName, targetSigningKey, recipientConfirmation }) }
    try { await request(config.baseUrl, path, config.deviceToken, init) }
    catch (error) {
      if (!(error instanceof TypeError)) throw error
      await request(config.baseUrl, path, config.deviceToken, init)
    }
    return { transfer, keyPair, secret, transcript, comparisonCode }
  } catch (error) {
    secret.fill(0)
    throw error
  }
}

async function targetStatus(transferId: string, session: VaultSession): Promise<OwnerTransferStatus> {
  const config = await sync(session)
  return (await request(config.baseUrl, `/owner-transfer/${encodeURIComponent(transferId)}`,
    config.deviceToken, { method: 'GET' })).json() as Promise<OwnerTransferStatus>
}

function assertTransferStatus(transfer: OwnerTransferInvitation, status: OwnerTransferStatus): void {
  if (status.state === 'expired') throw new Error(t('管理者移譲の有効期限が切れています。'))
  if (status.state === 'cancelled') throw new SyncStatusError('claimed-elsewhere', t('異なる受取申請が届いた可能性があります。新しい招待でやり直してください。'))
  if (status.transferId !== transfer.transferId || status.organizationId !== transfer.organizationId ||
      status.oldOwnerUserId !== transfer.oldOwnerUserId || status.targetUserId !== transfer.targetUserId ||
      status.ownerPublicKey !== transfer.ownerPublicKey || Date.parse(status.expiresAt) !== Date.parse(transfer.expiresAt)) {
    throw new Error(t('管理者移譲の取引情報が一致しません。'))
  }
}

export async function prepareOwnerTransfer(session: VaultSession, active: ActiveOwnerTransfer): Promise<PreparedOwnerTransfer> {
  const status = await getOwnerTransferStatus(session, active.transfer.transferId)
  assertTransferStatus(active.transfer, status)
  if (status.state !== 'target-ready' || !status.targetPublicKey || !status.targetDeviceId ||
      !status.targetDeviceName || !status.recipientConfirmation) throw new SyncStatusError('waiting', t('移譲先端末の準備を待っています。'))
  if (!status.targetSigningKey) throw new Error(t('移譲先の端末で署名鍵を確認できません。'))
  const transcript = ownerTranscript(active.transfer, status.targetPublicKey, status.targetDeviceId, status.targetDeviceName, status.targetSigningKey)
  if (!await verifyTransferConfirmation(active.secret, 'recipient', transcript, status.recipientConfirmation)) {
    throw new Error(t('移譲先を認証できません。新しい招待でやり直してください。'))
  }
  return { active, transcript, recipientConfirmation: status.recipientConfirmation,
    comparisonCode: await transferConfirmationCode(transcript) }
}

export async function approveOwnerTransfer(prepared: PreparedOwnerTransfer, session: VaultSession, confirmed: boolean,
  passphrase: string, keyFileValue: unknown): Promise<void> {
  if (!confirmed) throw new Error(t('両端末の端末名と照合番号を確認してください。'))
  const { active, transcript, recipientConfirmation } = prepared
  const { transfer, secret, keyPair } = active
  if (!keyPair) throw new Error(t('管理者移譲の招待をやり直してください。'))
  const config = await sync(session)
  if (baseUrl(config.baseUrl) !== transfer.syncBaseUrl || transcript.expiresAt <= Date.now()) {
    throw new Error(t('管理者移譲の同期先または有効期限を確認してください。'))
  }
  const status = await getOwnerTransferStatus(session, transfer.transferId)
  assertTransferStatus(transfer, status)
  if (!['target-ready', 'owner-provisioned', 'target-wrapped'].includes(status.state) ||
      status.targetPublicKey !== transcript.recipient.publicKey || status.targetDeviceId !== transcript.recipient.deviceId ||
      status.targetDeviceName !== transcript.recipientDeviceName || status.recipientConfirmation !== recipientConfirmation ||
      !status.targetSigningKey || !transcript.recipientSigningKey ||
      status.targetSigningKey.keyId !== transcript.recipientSigningKey.keyId ||
      status.targetSigningKey.publicKey !== transcript.recipientSigningKey.publicKey ||
      status.targetSigningKey.generation !== transcript.recipientSigningKey.generation) {
    throw new Error(t('確認後に移譲先が変わりました。新しい招待でやり直してください。'))
  }
  if (!prepared.submission) {
    if (status.state !== 'target-ready') throw new Error(t('管理者移譲の取引状態が変わりました。'))
    // The successor can only trust staff devices that this owner signed into the history.
    const signal = AbortSignal.timeout(15_000)
    await ensureOwnerRevocationCheckpoint(session, signal)
    await publishStaffRevocationKeys(session, signal)
    const omk = await unlockLocalManagementKey(passphrase, keyFileValue)
    try {
      const encryptedOwnerBundle = await encryptConfirmedOwnerTransferBundle({
        format: 'key-vault-owner-transfer-plaintext', version: 1, organizationId: transfer.organizationId,
        oldOwnerUserId: transfer.oldOwnerUserId, targetUserId: transfer.targetUserId,
        organizationManagementKey: toBase64Url(omk), issuedAt: new Date().toISOString(), expiresAt: transfer.expiresAt,
      }, keyPair, transcript, secret, recipientConfirmation)
      const senderConfirmation = await signTransferConfirmation(secret, 'sender', transcript)
      prepared.submission = { encryptedOwnerBundle, senderConfirmation }
    } finally { omk.fill(0) }
  }
  if (!active.keyPair || transcript.expiresAt <= Date.now()) throw new Error(t('管理者移譲の招待をやり直してください。'))
  await request(config.baseUrl, `/owner/transfer/${encodeURIComponent(transfer.transferId)}/provision`, config.deviceToken,
    { method: 'POST', body: JSON.stringify({ ownerPublicKey: transfer.ownerPublicKey, recipientConfirmation, ...prepared.submission }) })
  clearOwnerTransferSecrets(active)
}

export async function receiveOwnerTransfer(pending: PendingOwnerTransfer, session: VaultSession): Promise<ReceivedOwnerTransfer> {
  const status = await targetStatus(pending.transfer.transferId, session)
  assertTransferStatus(pending.transfer, status)
  if (!['owner-provisioned', 'target-wrapped'].includes(status.state) || !status.encryptedOwnerBundle || !status.senderConfirmation) {
    throw new SyncStatusError('waiting', t('現管理者の暗号化準備を待っています。'))
  }
  if (status.encryptedOwnerBundle.version !== 2 ||
      !await verifyTransferConfirmation(pending.secret, 'sender', pending.transcript, status.senderConfirmation)) {
    throw new Error(t('現管理者の端末を認証できません。'))
  }
  return { pending, encryptedOwnerBundle: status.encryptedOwnerBundle, senderConfirmation: status.senderConfirmation }
}

type RotationInput = Parameters<typeof prepareOrganizationKeyRotation>[0]

async function assertLocalTransferSigner(signer: VerifiedOwnerRotationSigner) {
  const local = await readDeviceSigningPublicKey(indexedDbDeviceLocalStore, signer.deviceId)
  if (!sameVaultRotationSigner(signer, {
    deviceId: local.deviceId, keyId: local.signingKeyId, generation: local.keyGeneration,
    publicKey: projectVerifiedEd25519Raw32(local.publicKeyBase64Url),
  })) throw new Error(t('照合した端末の署名鍵と一致しません。'))
}

async function signTransferRotation(session: VaultSession, signer: VerifiedOwnerRotationSigner, bytes: Uint8Array) {
  await assertLocalTransferSigner(signer)
  const signature = await signWithEnrolledDeviceKey(indexedDbDeviceLocalStore, session.personal.dek, signer.deviceId, (generation) => {
    if (generation !== signer.generation) throw new Error(t('照合した端末の署名鍵と一致しません。'))
    return bytes
  })
  if (!signature || !await verifyUseOnlyDeviceSignature(signer.publicKey, bytes, signature)) {
    throw new Error(t('照合した端末の署名鍵を使えません。'))
  }
  return signature
}

function successorSigner(transcript: TransferTranscript): VerifiedOwnerRotationSigner {
  const { recipientSigningKey, recipient, organizationId } = transcript
  if (!recipientSigningKey?.keyId || !recipient.deviceId) throw new Error(t('移譲先の端末で署名鍵を確認できません。'))
  const signer = { ...recipientSigningKey, keyId: recipientSigningKey.keyId, deviceId: recipient.deviceId, organizationId, ownerUserId: recipient.userId }
  assertOwnerRotationSigner(signer, { organizationId, ownerUserId: recipient.userId })
  return signer
}

export async function returnOwnerManagementWrap(received: ReceivedOwnerTransfer, session: VaultSession, passphrase: string,
  keyFileValue: unknown, confirmed: boolean, rebuild = false): Promise<AwaitingOwnerTransferActivation> {
  if (!confirmed) throw new Error(t('両端末の端末名と照合番号を確認してください。'))
  const { transfer, keyPair, transcript, secret } = received.pending
  const config = await sync(session)
  const status = await targetStatus(transfer.transferId, session)
  assertTransferStatus(transfer, status)
  if (!['owner-provisioned', 'target-wrapped'].includes(status.state) || status.senderConfirmation !== received.senderConfirmation ||
      status.targetPublicKey !== keyPair.publicKey || baseUrl(config.baseUrl) !== transfer.syncBaseUrl) {
    throw new Error(t('確認後に管理者移譲の状態が変わりました。'))
  }

  const path = '/owner-transfer/' + encodeURIComponent(transfer.transferId) + '/rotation'
  const signal = AbortSignal.timeout(60_000)
  if (rebuild || !received.candidate) {
    const signer = successorSigner(transcript)
    const snapshot = await (await request(config.baseUrl, path, config.deviceToken, { method: 'GET', signal })).json() as {
      managementGeneration: number; spaces: RotationInput['spaces']; trust: RotationInput['trust'] | null
    }
    if (await refreshOwnerRevocationTrust(session, signal)) {
      throw new SyncStatusError('waiting', t('管理者の鍵の確認を待っています'))
    }
    const listed = listedRotationDevices(snapshot.spaces)
    const current = await sync(session)
    const confirmedDevices = confirmedDeviceKeysForSuccessor(current, signer, transfer.oldOwnerUserId, listed)
    const unverified = new Set(listed.filter((device) => !isConfirmedDevice(confirmedDevices, device)).map(({ deviceId }) => deviceId))
    if (unverified.size > 0) {
      // Without the owner-signed history nobody else can be recognized, so the devices themselves are not at fault.
      if (!current.ownerRevocationTrust) throw new SyncStatusError('waiting', t('管理者の鍵の確認を待っています'))
      throw new SyncStatusError('waiting',
        t('確認できない端末が{count}台あるため、鍵を渡しませんでした。心当たりのない端末は失効し、使う端末は追加し直してください。', { count: unverified.size }))
    }
    const { userKek, target } = await deriveVerifiedLocalUserKek(passphrase, keyFileValue)
    let oldManagementKey: Uint8Array | undefined
    try {
      if (target.userId !== transfer.targetUserId || target.vaultId !== session.shared.envelope.vaultId ||
          session.identity.organizationId !== transfer.organizationId) {
        throw new Error(t('端末内の利用者情報が一致しません。'))
      }
      const bundle = await decryptConfirmedOwnerTransferBundle(received.encryptedOwnerBundle, keyPair,
        transcript, secret, received.senderConfirmation)
      oldManagementKey = fromBase64Url(bundle.organizationManagementKey)
      const prepared = await prepareOrganizationKeyRotation({
        operationId: transfer.transferId, organizationId: transfer.organizationId, ownerUserId: transfer.targetUserId,
        signer: { deviceId: signer.deviceId, keyId: signer.keyId, generation: signer.generation },
        spaces: snapshot.spaces, trust: snapshot.trust ?? undefined,
        trustCheckpoint: await useOnlyTrustCheckpoint(transfer.organizationId),
        nextUserKek: userKek, nextKdf: userKdfForEnvelope(session.shared.envelope, transfer.targetUserId), signal, confirmedDevices,
        successor: { oldOwnerUserId: transfer.oldOwnerUserId, oldManagementKey, managementGeneration: snapshot.managementGeneration },
      })
      const bytes = vaultRotationRecordBytes(prepared.record)
      const signature = await signTransferRotation(session, signer, bytes)
      received.candidate = { body: JSON.stringify({ request: prepared.request, record: toBase64Url(bytes), signature }),
        digest: await vaultRotationHash(bytes) }
    } finally {
      oldManagementKey?.fill(0)
      userKek.fill(0)
    }
  }

  if (!received.pending.keyPair || transcript.expiresAt <= Date.now()) throw new Error(t('管理者移譲の招待をやり直してください。'))
  const result = await (await request(config.baseUrl, path, config.deviceToken,
    { method: 'PUT', body: received.candidate.body, signal })).json() as { rotationDigest: string }
  if (result.rotationDigest !== received.candidate.digest) throw new Error(t('提出した鍵更新候補と応答が一致しません。'))
  return { transferId: transfer.transferId }
}

export interface FinalizedOwnerTransfer {
  transferId: string; state: 'completed'; oldOwnerRole: 'member'; revokedDeviceCount: number; mirrorRevokedCount: number
}

export async function finalizeOwnerTransfer(session: VaultSession, prepared: PreparedOwnerTransfer,
  candidate: RotationCandidate): Promise<FinalizedOwnerTransfer> {
  const { transfer } = prepared.active
  const config = await sync(session)
  const from = config.ownerRotationSigner
  if (!from || baseUrl(config.baseUrl) !== transfer.syncBaseUrl || session.identity.role !== 'owner' ||
      session.identity.userId !== transfer.oldOwnerUserId || Date.parse(transfer.expiresAt) <= Date.now()) {
    throw new Error(t('この端末で現在の管理者の署名鍵を確認できません。'))
  }
  assertOwnerRotationSigner(from, session.identity)
  const to = successorSigner(prepared.transcript)
  const { rotationDigest } = candidate
  const bytes = fromBase64Url(candidate.record)
  const fields: unknown = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes))
  if (!Array.isArray(fields) || fields.length !== 7 || fields[0] !== 'key-vault/vault-rotation-record/v1' ||
      fields[1] !== transfer.transferId || fields[2] !== transfer.organizationId ||
      JSON.stringify(fields[3]) !== JSON.stringify([to.deviceId, to.keyId, to.generation]) ||
      await vaultRotationHash(bytes) !== rotationDigest ||
      !await verifyUseOnlyDeviceSignature(to.publicKey, bytes, candidate.signature)) {
    throw new Error(t('照合した移譲先の鍵更新候補を確認できません。'))
  }
  const signature = await signTransferRotation(session, from, ownerRotationApprovalBytes({
    transferId: transfer.transferId, organizationId: transfer.organizationId, from, to, rotationDigest,
  }))
  const history = await signHistoryOperation(session, {
    action: 'owner-transfer', targetUserId: to.ownerUserId, revokedDeviceIds: [], revokedSigningKeyIds: [from.keyId],
    ownerTransfer: { id: transfer.transferId, rotationDigest, deviceId: to.deviceId, signingKeyId: to.keyId, publicKey: to.publicKey },
  })
  return (await request(config.baseUrl, '/owner/transfer/' + encodeURIComponent(transfer.transferId) + '/finalize', config.deviceToken,
    { method: 'POST', body: JSON.stringify({ rotationDigest, signature, history }) })).json() as Promise<FinalizedOwnerTransfer>
}

export async function activateTransferredOwnership(awaiting: AwaitingOwnerTransferActivation,
  session: VaultSession): Promise<{newOwnerUserId: string}> {
  const status = await targetStatus(awaiting.transferId, session)
  if (status.state !== 'completed' || status.targetUserId !== session.identity.userId ||
      status.organizationId !== session.identity.organizationId) throw new SyncStatusError('waiting', t('現管理者の最終確定を待っています。'))
  return { newOwnerUserId: status.targetUserId }
}
