import {
  constantTimeEqual,
  decryptVaultEnvelope,
  decodeUtf8,
  encryptVaultDocument,
  fromBase64Url,
  isLiveVaultWrappingKey,
  getEntryPath,
  managementRewrapContext,
  mergeRestoredServerDocuments,
  mergeVaultDocuments,
  randomBytes,
  sha256,
  toBase64Url,
  unwrapOrganizationManagementKey,
  utf8,
  unwrapSpaceKey,
  verifyRecipientProof,
  verifyRewrapTag,
  withRecipientProof,
  withRewrapTag,
  type RewrapTagContext,
  type VaultEnvelope,
  type VaultDocument,
  type EntryMergeConflict,
  type WrappedSpaceKey,
  type VaultWrappingKey,
} from '../core'
import { verifyRepromptPassphrase } from '../features/security/itemReprompt'
import { bootstrapCredentialReplacementBytes } from '../core/bootstrapCredential'
import { finishDeviceSigningKeyRewrap, projectVerifiedEd25519Raw32, readBoundDeviceId, readDeviceSigningPublicKey, replaceRecoveredDeviceSigner, signWithEnrolledDeviceKey, stageDeviceSigningKeyRewrap } from '../core/deviceSigningKey'
import { deriveOwnerRecoveryPublicKey, signOwnerRecoveryProof } from '../features/security/emergencyAccessCode'
import { verifyOwnerRotationApprovals, type OwnerRotationApproval } from '../core/ownerRotationApproval'
import { parseRevocationRecord, revocationRecordBytes, verifyOwnerRevocationPage, verifyRevocationCheckpoint, verifyRevocationSuccessor, type OwnerRevocationTrust, type RevocationRecord } from '../core/revocationHistory'
import { canonicalJson, verifySyncRevision, withSyncRevision } from '../core/syncRevision'
import { deriveUseOnlyTrustKey } from '../core/useOnlyTrustRegistry'
import { verifyUseOnlyDeviceSignature } from '../core/useOnlyRecipientTrust'
import type { VaultRotationEnvelope } from '../core/vaultRotationEnvelope'
import { assertOwnerRotationSigner, sameVaultRotationSigner, vaultRotationHash, vaultRotationRecordBytes,
  type TrustedVaultRotationSigner, type VaultRotationRecord, type VerifiedOwnerRotationSigner } from '../core/vaultRotationRecord'
import type { SpaceKind, VaultEntry } from '../features/vault/types'
import { indexedDbDeviceLocalStore, withDeviceSigningKeyWrite } from '../storage/deviceLocalStore'
import {
  commitEntryEnvelopes,
  discardUnlockKeyChangeStage,
  indexedDbEncryptedVaultStore,
  LocalVaultWriteConflict,
  promoteUnlockKeyChange,
  readRevocationHistoryHead,
  storeRevocationHistoryHead,
  stageUnlockKeyChange,
  type EncryptedSyncConfig,
  type StoredCipherEnvelope,
  type StoredVaultMetadata,
} from '../storage/encryptedVaultStore'
import {
  viewEntriesFromDocument,
  type SpaceSession,
  type VaultSession,
} from '../storage/vaultPersistence'
import { receiveStoredVaultRotationKey } from '../storage/vaultRecipientKey'
import { prepareStaffSharedKeyRotation, wrapReceivedVaultRotation } from './organizationKeyRotation'
import { isVerifiedRemote, rememberVerifiedRemote } from './verifiedRemote'
import { HttpEncryptedSyncTransport, publishStaffRevocationKey, readOwnerRecoveryChallenge, readOwnerRevocationTargets, readSignedRevocationPage, readStaffRevocationKeys, RECIPIENT_PROOF_UPGRADE_MESSAGE, recoverCurrentDevice, registerOwnerRecoveryPublicKey, revocationCheckpointRequest, SyncHttpError, type OwnerRecoveryAuthorization, type RemoteSpace, type SignedRevocationOperation } from './syncClient'
import { ownerSigningFingerprint } from './bootstrapPackage'
import { confirmDeviceKeys, isConfirmedDevice, listedRotationDevices } from './confirmedDeviceKeys'
import { t, tKey } from '../i18n/translate'
import { SyncStatusError } from './syncStatusError'
import { requestSignal } from './requestTimeout'
import { parseSyncUrl } from './syncUrl'

interface SpaceBinding {
  remoteRevision: number
  payloadHash: string
  /** Ciphertext-only common ancestor. It is itself stored inside the encrypted sync config. */
  baseEnvelope?: VaultEnvelope
}

interface BootstrapCredentialConfirmation {
  baseUrl: string
  replacedAt: string
}

export interface VaultSyncConfig {
  version: 1
  baseUrl: string
  deviceToken: string
  spaces: Record<SpaceKind, SpaceBinding>
  initialTrust?: Partial<Record<SpaceKind, { revision: number; payloadHash: string; recordedAt: string }>>
  ownerRotationSigner?: VerifiedOwnerRotationSigner
  revocationHistoryOrigin?: VerifiedOwnerRotationSigner
  ownerRevocationTrust?: OwnerRevocationTrust
  pendingOwnerRecoveryPublicKey?: string | null
  staffRevocationPins?: Record<string, { userId: string; role: 'member' | 'manager'; publicKey: string }>
  ownerRecoveryPending?: boolean
  bootstrapCredential?: { deviceId: string; candidate?: string }
  bootstrapCredentialNotice?: BootstrapCredentialConfirmation
  pendingDeviceRecovery?: {
    previousDeviceId: string | null
    deviceId: string
    deviceToken: string
    ownerRecovery?: OwnerRecoveryAuthorization
  }
}

export type VaultSyncState = 'unconfigured' | 'syncing' | 'synced' | 'update-available' | 'conflict' | 'offline' | 'error'

/** A Vault that nearly fills, or no longer fits, what the sync server takes for one Vault. */
export interface VaultSizeWarning {
  space: SpaceKind
  /** The server refused it, so nothing newer reaches the other devices until it gets smaller. */
  blocked: boolean
  used: number
  /** Unknown when the server refused the Vault and did not tell its limit. */
  limit?: number
}

export interface VaultSyncResult {
  session: VaultSession
  entries?: VaultEntry[]
  state: VaultSyncState
  label: string
  bootstrapCredentialReplaced?: BootstrapCredentialConfirmation
  conflicts?: VaultSyncConflictDescriptor[]
  pendingConflict?: PendingVaultSyncConflict
  /** The server went back to an older state; only the owner can accept it. */
  serverRolledBack?: boolean
  sizeWarning?: VaultSizeWarning
  /** Spaces whose rows `entries` replaces, when that differs from the spaces the rows name. */
  replacedSpaces?: SpaceKind[]
}

export interface VaultSyncConfigurationResult {
  config: VaultSyncConfig
  session: VaultSession
  /** The rows of the spaces taken from the server. The caller has to show them: a save made from the rows before
   * them reads as "the other device's items were deleted here". */
  entries?: VaultEntry[]
  replacedSpaces?: SpaceKind[]
  /** This device holds edits the server has not seen. They are kept; synchronizing next merges them or asks. */
  needsMerge: boolean
}

export interface VaultSyncConflictDescriptor {
  space: SpaceKind
  entryId: string
  fullPath: string
  reason: EntryMergeConflict['reason']
  changedFields: string[]
}

interface PendingVaultSyncConflictBase {
  space: SpaceKind
  local: VaultDocument
  remote: VaultDocument
  localPayloadHash: string
  remotePayloadHash: string
  remoteRevision: number
  remoteEnvelope: VaultEnvelope
}

export type PendingVaultSyncConflict = PendingVaultSyncConflictBase & (
  | { mode: 'entries'; base: VaultDocument; provisional: VaultDocument; conflicts: EntryMergeConflict[] }
  | { mode: 'space' }
)

export type VaultSyncConflictChoice = 'local' | 'remote'

/** The code stays visible so it can be quoted to support; the sentence says what it was about. */
function describeSyncCode(code: string): string {
  if (code.includes('REVOCATION_HISTORY')) return t('端末の失効の記録を確認できません ({code})', { code })
  if (code.startsWith('VAULT_ROTATION_')) return t('共有の鍵の切り替えを確認できません ({code})', { code })
  if (code.startsWith('DEVICE_SIGNING_KEY_') || code.startsWith('VAULT_RECIPIENT_')) return t('この端末の鍵を確認できません ({code})', { code })
  if (code.startsWith('DEVICE_LOCAL_STORE_')) return t('この端末へ保存できませんでした ({code})', { code })
  return t('同期エラー ({code})', { code })
}

/** The server holds an older state than this device last synchronized with, as after a restore from a backup. */
export class ServerRolledBack extends Error {
  constructor() {
    super(t('同期サーバーの中身が前より古くなっています。控えから戻した時は、管理者が「クラウド同期を設定」から受け入れてください。'))
    this.name = 'ServerRolledBack'
  }
}

export function classifyVaultSyncError(error: unknown, online: boolean): Pick<VaultSyncResult, 'state' | 'label' | 'serverRolledBack'> {
  if (error instanceof ServerRolledBack) return { state: 'error', label: error.message, serverRolledBack: true }
  if (error instanceof LocalVaultWriteConflict) return { state: 'conflict', label: error.message }
  if (error instanceof UnverifiedRecipientProof) return { state: 'error', label: error.message }
  if (!online) return { state: 'offline', label: t('オフライン') }
  if (error instanceof SyncHttpError && error.code === 'SHARED_KEY_ROTATION_PENDING') {
    return { state: 'error', label: t('共有の鍵を切り替え中です。管理者が次に解錠すると使えます') }
  }
  if (error instanceof SyncHttpError && error.status === 409) return { state: 'conflict', label: t('同期の競合') }
  if (error instanceof SyncHttpError && error.status === 401) return { state: 'error', label: t('同期の認証に失敗しました') }
  if (error instanceof SyncHttpError && error.status === 403) return { state: 'error', label: t('この端末には同期権限がありません') }
  if (error instanceof SyncHttpError && error.status === 413) return { state: 'error', label: t('金庫が大きすぎて同期できません') }
  if (error instanceof SyncHttpError && error.status === 426) {
    return { state: 'error', label: error.message === RECIPIENT_PROOF_UPGRADE_MESSAGE
      ? t('このアプリを新しい版にしてください') : t('更新してください') }
  }
  if (error instanceof TypeError || (error instanceof DOMException && error.name === 'TimeoutError')) {
    return { state: 'error', label: t('同期サーバーへ接続できません') }
  }
  // A DOMException carries the English text of the browser.
  if (!(error instanceof Error) || error instanceof DOMException || !error.message) return { state: 'error', label: t('同期エラー') }
  return { state: 'error', label: /^[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+$/u.test(error.message) ? describeSyncCode(error.message) : error.message }
}

const SYNC_AAD = utf8('Key Vault encrypted sync config v1')
const SPACE_KINDS: SpaceKind[] = ['shared', 'personal']

async function importConfigKey(dek: Uint8Array, usages: KeyUsage[]): Promise<CryptoKey> {
  return crypto.subtle.importKey('raw', dek as BufferSource, 'AES-GCM', false, usages)
}

function normalizeBaseUrl(value: string): string {
  const url = parseSyncUrl(value)
  if (url.username || url.password || url.search || url.hash) throw new Error(t('同期URLに認証情報やクエリを含めないでください。'))
  if (url.protocol !== 'https:' && !['localhost', '127.0.0.1'].includes(url.hostname)) {
    throw new Error(t('同期URLはHTTPSを使用してください。'))
  }
  return url.href.replace(/\/$/u, '')
}

async function encryptConfig(config: VaultSyncConfig, dek: Uint8Array): Promise<{ iv: string; ciphertext: string }> {
  const iv = randomBytes(12)
  const plaintext = utf8(JSON.stringify(config))
  try {
    const ciphertext = new Uint8Array(await crypto.subtle.encrypt(
      { name: 'AES-GCM', iv: iv as BufferSource, additionalData: SYNC_AAD as BufferSource },
      await importConfigKey(dek, ['encrypt']), plaintext as BufferSource,
    ))
    return { iv: toBase64Url(iv), ciphertext: toBase64Url(ciphertext) }
  } finally { plaintext.fill(0) }
}

async function decryptConfig(value: { iv: string; ciphertext: string }, dek: Uint8Array): Promise<VaultSyncConfig> {
  const plaintext = new Uint8Array(await crypto.subtle.decrypt(
    { name: 'AES-GCM', iv: fromBase64Url(value.iv) as BufferSource, additionalData: SYNC_AAD as BufferSource },
    await importConfigKey(dek, ['decrypt']), fromBase64Url(value.ciphertext) as BufferSource,
  ))
  try {
    const config = JSON.parse(decodeUtf8(plaintext)) as VaultSyncConfig
    if (config.version !== 1 || !config.baseUrl || !config.deviceToken || !config.spaces?.shared || !config.spaces.personal) {
      throw new Error(t('同期設定が壊れています。'))
    }
    return config
  } finally { plaintext.fill(0) }
}

async function storeConfig(config: VaultSyncConfig, session: VaultSession): Promise<void> {
  const metadata = await indexedDbEncryptedVaultStore.getMetadata()
  if (!metadata) throw new Error(t('会社管理鍵情報が見つかりません。'))
  await indexedDbEncryptedVaultStore.putMetadata({
    ...metadata,
    encryptedSyncConfig: await encryptConfig(config, session.personal.dek),
    savedAt: new Date().toISOString(),
  })
}

async function replaceConfiguredSession(config: VaultSyncConfig, session: VaultSession): Promise<void> {
  const metadata = await indexedDbEncryptedVaultStore.getMetadata()
  if (!metadata) throw new Error(t('会社管理鍵情報が見つかりません。'))
  const savedAt = new Date().toISOString()
  await indexedDbEncryptedVaultStore.replaceAll([
    { spaceId: session.shared.envelope.spaceId, revision: session.shared.revision,
      envelope: session.shared.envelope, savedAt },
    { spaceId: session.personal.envelope.spaceId, revision: session.personal.revision,
      envelope: session.personal.envelope, savedAt },
  ], {
    ...metadata,
    encryptedSyncConfig: await encryptConfig(config, session.personal.dek),
    savedAt,
  })
}

interface SyncCheckpoint {
  config: VaultSyncConfig
  metadata: StoredVaultMetadata & { encryptedSyncConfig: EncryptedSyncConfig }
}

async function readSyncCheckpoint(session: VaultSession): Promise<SyncCheckpoint | undefined> {
  const metadata = await indexedDbEncryptedVaultStore.getMetadata()
  const encrypted = metadata?.encryptedSyncConfig
  if (!metadata || !encrypted) return undefined
  return {
    config: await decryptConfig(encrypted, session.personal.dek),
    metadata: { ...metadata, encryptedSyncConfig: encrypted },
  }
}

/**
 * The sync config is shared by every window on this device, but a session is what one window unlocked with.
 * If another window saved since, this session is older than the config: it would look like a local edit on top
 * of the current server revision, and pushing it would erase the other window's entries everywhere.
 * Call after readSyncCheckpoint and before any write to the server.
 */
async function assertSessionIsStored(session: VaultSession): Promise<void> {
  for (const kind of SPACE_KINDS) {
    const { envelope, revision } = session[kind]
    const stored = await indexedDbEncryptedVaultStore.get(envelope.spaceId)
    if (!stored || stored.revision !== revision || !sameEncryptedEnvelope(stored.envelope, envelope)) {
      throw new LocalVaultWriteConflict(t('端末内の金庫が更新されました。'))
    }
  }
}

/**
 * A window saved in one space while the other was on its way: storing only the space that arrived would leave a
 * pair of vaults that no open window holds, and every later save would be refused. So both have to be unchanged.
 */
async function checkpointSpace(checkpoint: SyncCheckpoint, session: VaultSession, expected: SpaceSession, state: SpaceSession = expected): Promise<void> {
  const savedAt = new Date().toISOString()
  const next = { ...checkpoint.metadata, encryptedSyncConfig: await encryptConfig(checkpoint.config, session.personal.dek), savedAt }
  await indexedDbEncryptedVaultStore.putWithMetadata({
    spaceId: state.envelope.spaceId, revision: state.revision, envelope: state.envelope, savedAt,
  }, next, { revision: expected.revision, envelope: expected.envelope }, checkpoint.metadata.encryptedSyncConfig,
  SPACE_KINDS.map(kind => session[kind]).filter(({ envelope }) => envelope.spaceId !== state.envelope.spaceId)
    .map(({ envelope, revision }) => ({ spaceId: envelope.spaceId, revision, envelope })))
  checkpoint.metadata = next
}

export async function readVaultSyncConfig(session: VaultSession): Promise<VaultSyncConfig | undefined> {
  return (await readSyncCheckpoint(session))?.config
}

/** Credentials and public trust material needed for read-only signing checks while the vault is locked. */
export type SigningRevocationConfig = Pick<VaultSyncConfig, 'baseUrl' | 'deviceToken' | 'ownerRotationSigner' |
  'revocationHistoryOrigin' | 'ownerRevocationTrust' | 'ownerRecoveryPending'>

export async function verifyCurrentOwnerRevocationTrust(
  config: SigningRevocationConfig,
  identity: Pick<VaultSession['identity'], 'organizationId' | 'ownerUserId'>,
  signal: AbortSignal,
) {
  const anchor = config.ownerRotationSigner
  if (!anchor) return { pending: Boolean(config.ownerRecoveryPending) }
  const { organizationId } = identity
  const known = await readRevocationHistoryHead(organizationId)
  const previous = config.ownerRevocationTrust
  const origin = config.revocationHistoryOrigin ?? anchor
  let trust: OwnerRevocationTrust = previous ?? {
    head: null, ownerKeyRevoked: false,
    owner: { organizationId, userId: origin.ownerUserId, deviceId: origin.deviceId,
      signingKeyId: origin.keyId, publicKey: origin.publicKey, role: 'owner' },
  }
  let agreedWithKnown = !known || (trust.head?.revision === known.revision && trust.head.hash === known.hash)
  if (known && trust.head?.revision === known.revision && !agreedWithKnown) throw new Error('REVOCATION_HISTORY_LINK_INVALID')
  for (;;) {
    const page = await readSignedRevocationPage(config.baseUrl, config.deviceToken, trust.head?.revision ?? 0, signal)
    if (page === undefined) {
      if (known || trust.head) throw new Error('REVOCATION_HISTORY_LINK_INVALID')
      return { pending: Boolean(config.ownerRecoveryPending) }
    }
    trust = await verifyOwnerRevocationPage(trust, page, undefined, head => {
      if (known?.revision === head.revision) {
        if (known.hash !== head.hash) throw new Error('REVOCATION_HISTORY_LINK_INVALID')
        agreedWithKnown = true
      }
    })
    const latest = (page as { head: { revision: number } | null }).head
    if (!latest || trust.head?.revision === latest.revision) break
  }
  if (!agreedWithKnown && (!known || !previous?.head || previous.head.revision <= known.revision)) {
    throw new Error('REVOCATION_HISTORY_LINK_INVALID')
  }
  if (!trust.head) return { pending: Boolean(config.ownerRecoveryPending) }
  if (!previous?.head && config.revocationHistoryOrigin &&
      (trust.owner.userId !== anchor.ownerUserId || trust.owner.deviceId !== anchor.deviceId ||
        trust.owner.signingKeyId !== anchor.keyId || trust.owner.publicKey !== anchor.publicKey)) {
    throw new Error('REVOCATION_HISTORY_AUTHORITY_INVALID')
  }
  const sameOwner = trust.owner.userId === identity.ownerUserId
  const recovered = sameOwner && !trust.ownerKeyRevoked &&
    (trust.owner.deviceId !== anchor.deviceId || trust.owner.signingKeyId !== anchor.keyId)
  return { trust: { ...trust, head: trust.head }, known, recovered,
    pending: trust.ownerKeyRevoked || (!recovered && Boolean(config.ownerRecoveryPending)) }
}

export async function refreshOwnerRevocationTrust(session: VaultSession, signal: AbortSignal): Promise<boolean> {
  const checkpoint = await readSyncCheckpoint(session)
  if (!checkpoint) return false
  const { config } = checkpoint
  const previous = config.ownerRevocationTrust
  const { trust, known, recovered, pending } = await verifyCurrentOwnerRevocationTrust(config, session.identity, signal)
  if (!trust) return pending
  if (recovered) {
    config.ownerRotationSigner = { organizationId: session.identity.organizationId, ownerUserId: trust.owner.userId,
      deviceId: trust.owner.deviceId, keyId: trust.owner.signingKeyId, publicKey: trust.owner.publicKey, generation: 1 }
    delete config.ownerRecoveryPending
  }
  if (!previous || previous.head?.hash !== trust.head.hash || recovered) {
    config.ownerRevocationTrust = trust
    await checkpointSpace(checkpoint, session, session.personal)
  }
  if (!known || known.revision < trust.head.revision) await storeRevocationHistoryHead(known, trust.head)
  return pending
}

export async function signHistoryOperation(
  session: VaultSession,
  operation: Omit<RevocationRecord, 'organizationId' | 'actorUserId' | 'actorDeviceId' | 'actorSigningKeyId' |
    'actorRole' | 'revision' | 'previousRevision' | 'previousHash'>,
  signal = AbortSignal.timeout(4_000),
): Promise<SignedRevocationOperation | undefined> {
  if (await refreshOwnerRevocationTrust(session, signal)) throw new SyncStatusError('waiting', t('管理者の鍵の確認を待っています'))
  const config = await readVaultSyncConfig(session)
  const trust = config?.ownerRevocationTrust
  const head = trust?.head
  if (!config || !head) return undefined
  if (operation.action === 'staff-suspend' || operation.action === 'owner-transfer') {
    const affectedUserId = operation.action === 'owner-transfer' ? session.identity.userId : operation.targetUserId
    operation = { ...operation, revokedDeviceIds: await readOwnerRevocationTargets(config.baseUrl, config.deviceToken, affectedUserId, signal) }
  }
  const deviceId = await readBoundDeviceId(indexedDbDeviceLocalStore)
  const actor = session.identity.role === 'owner' ? trust.owner : deviceId ? trust.staff?.[deviceId] : undefined
  if (!actor || actor.userId !== session.identity.userId || actor.deviceId !== deviceId || actor.role !== session.identity.role) {
    throw new SyncStatusError('waiting', t('管理者の鍵の確認を待っています'))
  }
  if (actor.role !== 'owner' && operation.revokedDeviceIds.some(id => trust.staff?.[id]?.userId !== actor.userId)) {
    throw new SyncStatusError('waiting', t('スタッフの署名鍵の確認を待っています'))
  }
  const local = await readDeviceSigningPublicKey(indexedDbDeviceLocalStore, actor.deviceId)
  if (local.signingKeyId !== actor.signingKeyId || projectVerifiedEd25519Raw32(local.publicKeyBase64Url) !== actor.publicKey) {
    throw new SyncStatusError('waiting', t('管理者の鍵の確認を待っています'))
  }
  const record: RevocationRecord = {
    ...operation, organizationId: actor.organizationId, actorUserId: actor.userId, actorDeviceId: actor.deviceId,
    actorSigningKeyId: actor.signingKeyId, actorRole: actor.role, previousRevision: head.revision, previousHash: head.hash,
    revision: head.revision + 1,
  }
  const signature = await signWithEnrolledDeviceKey(indexedDbDeviceLocalStore, session.personal.dek, actor.deviceId, revocationRecordBytes(record))
  if (!signature) throw new Error('DEVICE_SIGNING_KEY_UNAVAILABLE')
  await verifyRevocationSuccessor(head, record, signature, actor)
  return { previousRevision: head.revision, previousHash: head.hash, signature }
}

export async function stageOwnerRecoveryPublicKey(session: VaultSession, code: string | null): Promise<void> {
  if (session.identity.role !== 'owner') return
  const checkpoint = await readSyncCheckpoint(session)
  if (!checkpoint) return
  checkpoint.config.pendingOwnerRecoveryPublicKey = code === null ? null : await deriveOwnerRecoveryPublicKey(code,
    session.identity.organizationId, session.identity.userId)
  await checkpointSpace(checkpoint, session, session.personal)
}

export async function publishPendingOwnerRecoveryPublicKey(session: VaultSession, signal: AbortSignal): Promise<void> {
  if (session.identity.role !== 'owner') return
  const config = await readVaultSyncConfig(session)
  const publicKey = config?.pendingOwnerRecoveryPublicKey
  if (!config || publicKey === undefined) return
  const history = await signHistoryOperation(session, {
    action: 'owner-recovery-key', targetUserId: session.identity.userId,
    revokedDeviceIds: [], revokedSigningKeyIds: [], recoveryPublicKey: publicKey,
  }, signal)
  if (!history) return
  const checkpoint = await readSyncCheckpoint(session)
  if (checkpoint?.config.pendingOwnerRecoveryPublicKey !== publicKey) return
  if ((checkpoint.config.ownerRevocationTrust?.owner.recoveryPublicKey ?? null) !== publicKey) {
    await registerOwnerRecoveryPublicKey(config.baseUrl, config.deviceToken, publicKey, history, signal)
  }
  delete checkpoint.config.pendingOwnerRecoveryPublicKey
  await checkpointSpace(checkpoint, session, session.personal)
}

export async function ensureOwnerRevocationCheckpoint(session: VaultSession, signal: AbortSignal): Promise<void> {
  if (session.identity.role !== 'owner') return
  const config = await readVaultSyncConfig(session)
  const anchor = config?.ownerRotationSigner
  if (!config || !anchor || config.ownerRevocationTrust?.head || config.ownerRecoveryPending ||
      anchor.deviceId !== await readBoundDeviceId(indexedDbDeviceLocalStore)) return
  assertOwnerRotationSigner(anchor, session.identity)
  const draft = await revocationCheckpointRequest(config.baseUrl, config.deviceToken, signal)
  if (!draft || typeof draft !== 'object' || !('payload' in draft) || typeof draft.payload !== 'string') return
  const record = parseRevocationRecord(draft.payload)
  const signature = await signWithEnrolledDeviceKey(indexedDbDeviceLocalStore, session.personal.dek, anchor.deviceId, revocationRecordBytes(record))
  if (!signature) throw new Error('DEVICE_SIGNING_KEY_UNAVAILABLE')
  await verifyRevocationCheckpoint(record, signature, {
    organizationId: anchor.organizationId, userId: anchor.ownerUserId, deviceId: anchor.deviceId,
    signingKeyId: anchor.keyId, publicKey: anchor.publicKey, role: 'owner',
  })
  await revocationCheckpointRequest(config.baseUrl, config.deviceToken, signal, signature)
  await refreshOwnerRevocationTrust(session, signal)
}

export async function publishStaffRevocationKeys(session: VaultSession, signal: AbortSignal): Promise<void> {
  if (session.identity.role !== 'owner') return
  const config = await readVaultSyncConfig(session)
  const trust = config?.ownerRevocationTrust
  if (!config || !trust?.head || trust.ownerKeyRevoked || trust.owner.deviceId !==
      await readBoundDeviceId(indexedDbDeviceLocalStore)) return
  const unpublished = (await readStaffRevocationKeys(config.baseUrl, config.deviceToken, signal)).filter((listed) => {
    const current = trust.staff?.[listed.deviceId]
    return current?.signingKeyId !== listed.signingKeyId || current.publicKey !== listed.publicKey ||
      current.userId !== listed.userId || current.role !== listed.role
  })
  const confirmed = await confirmDeviceKeys(session, config,
    unpublished.map(({ publicKey: signingPublicKey, ...listed }) => ({ ...listed, signingPublicKey })), signal)
  for (const { userId, ...staffGrant } of unpublished) {
    const pin = config.staffRevocationPins?.[staffGrant.deviceId]
    if (pin && (pin.userId !== userId || pin.publicKey !== staffGrant.publicKey || pin.role !== staffGrant.role)) continue
    if (!isConfirmedDevice(confirmed, { userId, deviceId: staffGrant.deviceId, signingPublicKey: staffGrant.publicKey })) continue
    const history = await signHistoryOperation(session, {
      action: 'staff-grant', targetUserId: userId, revokedDeviceIds: [], revokedSigningKeyIds: [], staffGrant,
    }, signal)
    if (history) await publishStaffRevocationKey(config.baseUrl, config.deviceToken, staffGrant.deviceId, history, signal)
  }
}

export async function pinStaffRevocationKey(
  session: VaultSession,
  deviceId: string,
  key: { userId: string; role: 'member' | 'manager'; publicKey: string },
): Promise<void> {
  const checkpoint = await readSyncCheckpoint(session)
  if (!checkpoint || session.identity.role !== 'owner') throw new Error('REVOCATION_HISTORY_AUTHORITY_INVALID')
  checkpoint.config.staffRevocationPins = { ...checkpoint.config.staffRevocationPins, [deviceId]: key }
  await checkpointSpace(checkpoint, session, session.personal)
}

/** The expected fingerprint must be received directly from the Owner via a separate channel. */
export async function confirmOwnerRotationSigner(
  session: VaultSession, candidate: VerifiedOwnerRotationSigner, expectedFingerprint: string,
): Promise<void> {
  const signer = structuredClone(candidate)
  assertOwnerRotationSigner(signer, session.identity)
  if (await ownerSigningFingerprint(signer.publicKey) !== expectedFingerprint.trim().toUpperCase()) {
    throw new Error('VAULT_ROTATION_OWNER_SIGNER_UNVERIFIED')
  }
  const checkpoint = await readSyncCheckpoint(session)
  if (!checkpoint || checkpoint.metadata.pendingUnlockKeyChange) {
    throw new Error('VAULT_ROTATION_OWNER_SIGNER_UNVERIFIED')
  }
  const previous = checkpoint.config.ownerRotationSigner
  if (previous) {
    assertOwnerRotationSigner(previous, session.identity)
    if (!sameVaultRotationSigner(previous, signer)) throw new Error('VAULT_ROTATION_OWNER_SIGNER_MISMATCH')
    return
  }
  checkpoint.config.ownerRotationSigner = signer
  await checkpointSpace(checkpoint, session, session.personal)
}

interface ReceivedOrganizationRotation {
  deviceId: string
  recipientGeneration: number
  signed: { record: VaultRotationRecord; signature: string }
  trustedSigner: TrustedVaultRotationSigner
  ownerApprovals?: OwnerRotationApproval[]
  spaces: Record<SpaceKind, { revision: number; body: VaultEnvelope; delivery: VaultRotationEnvelope }>
  wrappedManagementKey?: WrappedSpaceKey
}

type ReceivedSharedRotation = Omit<ReceivedOrganizationRotation, 'spaces' | 'wrappedManagementKey'> & {
  spaces: Pick<ReceivedOrganizationRotation['spaces'], 'shared'>
  sharedOnly: true
  wrappedManagementKey?: never
}

export async function receiveStaffSharedKeyRotation(
  session: VaultSession, userKek: VaultWrappingKey, signal: AbortSignal,
): Promise<VaultSession | undefined> {
  const config = await readVaultSyncConfig(session)
  if (!config) return undefined
  const transport = new HttpEncryptedSyncTransport(config.baseUrl)
  const delivery = await transport.pullVaultRotationDelivery(session.identity.spaceIds.shared, config.deviceToken, signal, true)
  if (!delivery || delivery.revision <= config.spaces.shared.remoteRevision) return undefined
  if (delivery.deviceId !== await readBoundDeviceId(indexedDbDeviceLocalStore) ||
      delivery.signed.record.management !== null || delivery.signed.record.trust !== null) {
    throw new Error('VAULT_ROTATION_INCONSISTENT_DELIVERY')
  }
  return saveReceivedOrganizationRotation(session, userKek, { ...delivery, spaces: { shared: delivery }, sharedOnly: true }, signal)
}

export interface StaffKeyRotationResult {
  rotated: number
  /** 'unverified': a listed device could not be traced to a key confirmed on this device, so nothing was sealed. */
  pending?: 'recipients' | 'owner' | 'retry' | 'unverified'
  pendingRecipientUserIds?: string[]
  /** The devices without a registered recipient key. Only the owner may decide to go on without them. */
  pendingRecipientDevices?: { deviceId: string; userId: string; deviceName?: string }[]
}

/**
 * `leaveOut` holds the ids of the unregistered devices the owner was shown and chose to go on without.
 * It never removes a device that has a key, and one unregistered device outside the list stops the rotation.
 */
export async function commitPendingStaffKeyRotations(
  session: VaultSession, userKek: VaultWrappingKey, signal: AbortSignal, leaveOut: readonly string[] = [],
): Promise<StaffKeyRotationResult> {
  if (session.identity.role !== 'owner') return { rotated: 0, pending: 'owner' }
  const checkpoint = await readSyncCheckpoint(session)
  if (!checkpoint || checkpoint.metadata.pendingUnlockKeyChange) return { rotated: 0, pending: 'retry' }
  const { config } = checkpoint
  const signer = config.ownerRotationSigner
  const management = checkpoint.metadata.wrappedManagementKey
  if (!signer || !management || signer.deviceId !== await readBoundDeviceId(indexedDbDeviceLocalStore)) {
    return { rotated: 0, pending: 'owner' }
  }
  assertOwnerRotationSigner(signer, session.identity)
  const { organizationId, userId: ownerUserId } = session.identity
  const transport = new HttpEncryptedSyncTransport(config.baseUrl)
  const token = config.deviceToken
  type PendingOperation = Pick<Parameters<typeof prepareStaffSharedKeyRotation>[0], 'operationId' | 'spaces'>
  let pending: { operations: PendingOperation[] }
  try {
    pending = await transport.listPendingStaffRotations(token, signal)
  } catch (error) {
    if (error instanceof SyncHttpError && error.status === 404) return { rotated: 0, pending: 'retry' }
    throw error
  }
  const result: StaffKeyRotationResult = { rotated: 0 }
  if (pending.operations.length === 0) return result
  // Revocations signed elsewhere must be known before the listed devices are compared.
  if (await refreshOwnerRevocationTrust(session, signal)) return { rotated: 0, pending: 'owner' }
  const confirmedDevices = await confirmDeviceKeys(session, await readVaultSyncConfig(session) ?? config,
    listedRotationDevices(pending.operations.flatMap(operation => operation.spaces)), signal)
  const pendingRecipients = new Set<string>()
  const pendingDevices = new Map<string, NonNullable<StaffKeyRotationResult['pendingRecipientDevices']>[number]>()
  const accepted = new Set(leaveOut)
  const unverifiedUsers = new Set<string>()
  for (const operation of pending.operations) {
    signal.throwIfAborted()
    const unverified = listedRotationDevices(operation.spaces).filter(device => !isConfirmedDevice(confirmedDevices, device))
    if (unverified.length > 0) {
      for (const device of unverified) unverifiedUsers.add(device.userId)
      continue
    }
    const unprepared = operation.spaces.flatMap(space => space.devices.filter(device => !device.recipientKey))
    if (unprepared.some(device => !accepted.has(device.deviceId))) {
      result.pending = 'recipients'
      for (const { deviceId, userId, deviceName } of unprepared) {
        pendingRecipients.add(userId)
        pendingDevices.set(deviceId, { deviceId, userId, deviceName })
      }
      continue
    }
    const { record, spaces } = await prepareStaffSharedKeyRotation({
      ...operation, spaces: operation.spaces.map(space => ({ ...space,
        excludedDeviceIds: space.devices.filter(device => !device.recipientKey).map(device => device.deviceId) })),
      organizationId, ownerUserId, management, userKek, signal, ownerPersonalDek: session.personal.dek,
      confirmedDevices,
      signer: { deviceId: signer.deviceId, keyId: signer.keyId, generation: signer.generation },
    })
    const bytes = vaultRotationRecordBytes(record)
    const signature = await signWithEnrolledDeviceKey(indexedDbDeviceLocalStore, session.personal.dek, signer.deviceId, generation => {
      if (generation !== signer.generation) throw new Error('VAULT_ROTATION_SIGNER_CHANGED')
      return bytes
    })
    if (!signature || !await verifyUseOnlyDeviceSignature(signer.publicKey, bytes, signature)) {
      throw new Error('VAULT_ROTATION_SIGNER_CHANGED')
    }
    const request = { operationId: operation.operationId, spaces, signature }
    try {
      await transport.commitStaffRotation(token, request, signal)
    } catch (error) {
      if (signal.aborted || !(error instanceof TypeError || (error instanceof SyncHttpError && error.status >= 500))) throw error
      await transport.commitStaffRotation(token, request, signal)
    }
    result.rotated += spaces.length
  }
  if (unverifiedUsers.size > 0) {
    result.pending = 'unverified'
    result.pendingRecipientUserIds = [...unverifiedUsers]
  } else if (pendingRecipients.size > 0) {
    result.pendingRecipientUserIds = [...pendingRecipients]
    result.pendingRecipientDevices = [...pendingDevices.values()]
  }
  return result
}

export async function receiveOrganizationRotation(
  session: VaultSession, userKek: Uint8Array, signal: AbortSignal, receivedUserKek = userKek,
): Promise<VaultSession | undefined> {
  const checkpoint = await readSyncCheckpoint(session)
  if (!checkpoint) return undefined
  const { config } = checkpoint
  const transport = new HttpEncryptedSyncTransport(config.baseUrl)
  const [shared, personal] = await Promise.all([
    transport.pullVaultRotationDelivery(session.identity.spaceIds.shared, config.deviceToken, signal),
    transport.pullVaultRotationDelivery(session.identity.spaceIds.personal, config.deviceToken, signal),
  ])
  if ((!shared || shared.revision <= config.spaces.shared.remoteRevision) &&
      (!personal || personal.revision <= config.spaces.personal.remoteRevision)) return undefined
  const deviceId = await readBoundDeviceId(indexedDbDeviceLocalStore)
  if (!shared || !personal || !deviceId || shared.deviceId !== deviceId || personal.deviceId !== deviceId ||
      shared.recipientGeneration !== personal.recipientGeneration ||
      !sameVaultRotationSigner(shared.trustedSigner, personal.trustedSigner) ||
      canonicalJson(shared.ownerApprovals ?? []) !== canonicalJson(personal.ownerApprovals ?? []) ||
      shared.signed.signature !== personal.signed.signature ||
      !constantTimeEqual(vaultRotationRecordBytes(shared.signed.record), vaultRotationRecordBytes(personal.signed.record))) {
    throw new Error('VAULT_ROTATION_INCONSISTENT_DELIVERY')
  }
  const pinnedSigner = config.ownerRotationSigner
  if (!pinnedSigner) throw new Error('VAULT_ROTATION_OWNER_SIGNER_UNVERIFIED')
  assertOwnerRotationSigner(pinnedSigner, session.identity)
  const verified = await verifyOwnerRotationApprovals(pinnedSigner, shared.ownerApprovals ?? [], shared.signed.record)
  const becameOwner = verified.ownerUserId === session.identity.userId && verified.ownerUserId !== pinnedSigner.ownerUserId
  const wrappedManagementKey = checkpoint.metadata.wrappedManagementKey || becameOwner
    ? await transport.pullManagementWrap(config.deviceToken, signal) : undefined
  return saveReceivedOrganizationRotation(session, userKek, {
    deviceId, recipientGeneration: shared.recipientGeneration,
    signed: shared.signed, trustedSigner: shared.trustedSigner, ownerApprovals: shared.ownerApprovals,
    spaces: { shared, personal }, wrappedManagementKey,
  }, signal, receivedUserKek)
}

/** Commit the signed deliveries with local wrappers and the sync config encrypted under the new personal key. */
export function saveReceivedOrganizationRotation(
  session: VaultSession, userKek: VaultWrappingKey, update: ReceivedOrganizationRotation | ReceivedSharedRotation, signal: AbortSignal,
  receivedUserKek = userKek,
): Promise<VaultSession> {
  const received = structuredClone(update)
  const sharedOnly = 'sharedOnly' in received
  const kinds: readonly SpaceKind[] = sharedOnly ? ['shared'] : SPACE_KINDS
  return withDeviceSigningKeyWrite(async () => {
    signal.throwIfAborted()
    const checkpoint = await readSyncCheckpoint(session)
    if (!checkpoint || checkpoint.metadata.pendingUnlockKeyChange) {
      throw new Error('VAULT_ROTATION_LOCAL_UNLOCK_CHANGE_PENDING')
    }
    const pinnedSigner = checkpoint.config.ownerRotationSigner
    if (!pinnedSigner) throw new Error('VAULT_ROTATION_OWNER_SIGNER_UNVERIFIED')
    assertOwnerRotationSigner(pinnedSigner, session.identity)
    const signer = await verifyOwnerRotationApprovals(pinnedSigner, received.ownerApprovals ?? [], received.signed.record)
    if (!received.trustedSigner || !sameVaultRotationSigner(signer, received.trustedSigner) ||
        (sharedOnly && !sameVaultRotationSigner(signer, pinnedSigner))) {
      throw new Error('VAULT_ROTATION_OWNER_SIGNER_MISMATCH')
    }
    const { organizationId, userId, spaceIds } = session.identity
    const becameOwner = signer.ownerUserId === userId && signer.ownerUserId !== pinnedSigner.ownerUserId
    const keys: Uint8Array[] = []
    let newTrustKey: Uint8Array | undefined
    const next = { ...session }
    if (signer !== pinnedSigner) {
      next.identity = { ...session.identity, ownerUserId: signer.ownerUserId, role: becameOwner ? 'owner' : session.identity.role }
      checkpoint.config.revocationHistoryOrigin ??= pinnedSigner
      checkpoint.config.ownerRotationSigner = signer
    }
    try {
      for (const kind of kinds) {
        const state = session[kind]
        const binding = checkpoint.config.spaces[kind]
        const { revision, body, delivery } = kind === 'shared' ? received.spaces.shared : (received as ReceivedOrganizationRotation).spaces.personal
        if (revision <= binding.remoteRevision || body.vaultId !== state.envelope.vaultId || !isLiveVaultWrappingKey(userKek)) {
          throw new Error('VAULT_ROTATION_LOCAL_STATE_INVALID')
        }
        const previous = state.envelope.wrappedKeys.find(wrap => wrap.recipientType === 'user' && wrap.recipientId === userId)
        if (!previous) throw new Error('VAULT_ROTATION_LOCAL_WRAP_MISSING')
        const unlocked = await unwrapSpaceKey(previous, userKek, state.envelope.vaultId)
        try {
          if (!constantTimeEqual(unlocked, state.dek)) throw new Error('VAULT_ROTATION_LOCAL_WRAP_INVALID')
        } finally {
          unlocked.fill(0)
        }

        const dek = await receiveStoredVaultRotationKey({
          organizationId, spaceId: spaceIds[kind], userId, deviceId: received.deviceId,
          recipientGeneration: received.recipientGeneration, revision,
        }, delivery, body, received.signed, signer)
        keys.push(dek)
        const remoteDocument = await decryptVaultEnvelope(body, dek)
        const localChanged = state.envelope.payloadHash !== binding.payloadHash
        const { syncRevision: _remoteProof, ...localEnvelope } = body
        const ownWraps = body.wrappedKeys.filter(wrap => wrap.recipientType === 'user' && wrap.recipientId === userId)
        if (ownWraps.length > 1 || !isLiveVaultWrappingKey(receivedUserKek)) throw new Error('VAULT_ROTATION_LOCAL_WRAP_INVALID')
        const wraps = [...body.wrappedKeys]
        const [ownWrap] = ownWraps
        if (ownWrap) {
          const confirmed = await unwrapSpaceKey(ownWrap, receivedUserKek, body.vaultId)
          try {
            if (!constantTimeEqual(confirmed, dek)) throw new Error('VAULT_ROTATION_LOCAL_WRAP_INVALID')
          } finally {
            confirmed.fill(0)
          }
        } else {
          wraps.push(await wrapReceivedVaultRotation(body, dek, state.envelope, userId, receivedUserKek))
        }
        let envelope: VaultEnvelope = { ...localEnvelope, wrappedKeys: wraps }
        if (localChanged) {
          if (!binding.baseEnvelope) throw new Error('VAULT_ROTATION_LOCAL_EDITS_PENDING')
          const [base, local] = await Promise.all([
            decryptVaultEnvelope(binding.baseEnvelope, state.dek),
            decryptVaultEnvelope(state.envelope, state.dek),
          ])
          const merged = mergeVaultDocuments(base, local, remoteDocument)
          if (merged.hasConflicts) throw new Error('VAULT_ROTATION_LOCAL_EDITS_PENDING')
          const { staffRecovery: _priorCredential, ...mergedDocument } = merged.document
          envelope = await encryptVaultDocument({
            ...mergedDocument,
            ...(remoteDocument.staffRecovery ? { staffRecovery: remoteDocument.staffRecovery } : {}),
          }, dek, wraps, envelope.kdf, envelope.formatVersion)
        }
        next[kind] = { dek, envelope, revision: state.revision + 1 }
        checkpoint.config.spaces[kind] = { remoteRevision: revision, payloadHash: body.payloadHash, baseEnvelope: body }
      }

      const shared = next.shared.envelope
      const ownShared = ownUserWrappedKey(shared, userId)
      if (ownShared.recipientProof && !await verifyRecipientProof(
        next.personal.dek, recipientProofContext(next, shared), ownShared,
      )) throw new UnverifiedRecipientProof()

      const management = received.wrappedManagementKey
      const previousManagement = checkpoint.metadata.wrappedManagementKey
      if (!sharedOnly && Boolean(management) !== (Boolean(previousManagement) || becameOwner)) throw new Error('VAULT_ROTATION_MANAGEMENT_WRAP_INVALID')
      if (management) {
        const change = received.signed.record.management
        if (!change) throw new Error('VAULT_ROTATION_MANAGEMENT_WRAP_INVALID')
        const [oldGeneration, newGeneration, wrapHash] = change
        assertManagementWrappedKey(management, userId)
        if (!isLiveVaultWrappingKey(receivedUserKek) || (previousManagement && wrappedGeneration(previousManagement) > oldGeneration) ||
            wrappedGeneration(management) !== newGeneration ||
            await vaultRotationHash(utf8(canonicalJson(management))) !== wrapHash ||
            !await verifyRewrapTag(next.personal.dek, managementRewrapContext(organizationId), management)) {
          throw new Error('VAULT_ROTATION_MANAGEMENT_WRAP_INVALID')
        }
        const key = await unwrapOrganizationManagementKey(management, receivedUserKek, organizationId)
        try { newTrustKey = await deriveUseOnlyTrustKey(organizationId, key) }
        finally { key.fill(0) }
        next.useOnlyTrustKey = newTrustKey
      }
      signal.throwIfAborted()
      const savedAt = new Date().toISOString()
      const metadata = {
        ...checkpoint.metadata, encryptedSyncConfig: await encryptConfig(checkpoint.config, next.personal.dek), savedAt,
      }
      // A previous rotation may have committed but left its signing-key wrapper staged.
      const current = await indexedDbEncryptedVaultStore.get(spaceIds.personal)
      if (!current || current.revision !== session.personal.revision ||
          JSON.stringify(current.envelope) !== JSON.stringify(session.personal.envelope)) {
        throw new LocalVaultWriteConflict(t('端末内の個人金庫が更新されました。'))
      }
      signal.throwIfAborted()
      if (!sharedOnly) await stageDeviceSigningKeyRewrap(indexedDbDeviceLocalStore, session.personal.dek, next.personal.dek)
      await commitEntryEnvelopes(kinds.map(kind => ({
        expected: { spaceId: spaceIds[kind], revision: session[kind].revision, envelope: session[kind].envelope },
        replacement: { spaceId: spaceIds[kind], revision: next[kind].revision, envelope: next[kind].envelope, savedAt },
      })), {
        metadata, expectedConfig: checkpoint.metadata.encryptedSyncConfig,
        ...(signer !== pinnedSigner ? { ownerChange: {
          expected: pinnedSigner.ownerUserId, replacement: signer.ownerUserId, promoteToOwner: becameOwner,
        } } : {}),
        ...(management
          ? { managementWrap: { expected: previousManagement, replacement: management } } : {}),
      }, { signal })
    } catch (error) {
      for (const key of keys) key.fill(0)
      newTrustKey?.fill(0)
      throw error
    }
    // A later unlock can finish adopting the staged wrapper if cleanup was interrupted.
    if (!sharedOnly) await finishDeviceSigningKeyRewrap(indexedDbDeviceLocalStore, next.personal.dek).catch(() => undefined)
    return next
  })
}

function isVaultEnvelope(value: unknown, spaceId: string): value is VaultEnvelope {
  if (!value || typeof value !== 'object') return false
  const candidate = value as Partial<VaultEnvelope>
  return candidate.format === 'key-vault-envelope' && (candidate.formatVersion === 1 || candidate.formatVersion === 2) &&
    candidate.spaceId === spaceId && typeof candidate.payloadHash === 'string' && Boolean(candidate.payload)
}

async function assertAuthenticatedSyncRevision(
  state: SpaceSession,
  envelope: VaultEnvelope,
  revision: number,
  binding?: SpaceBinding,
): Promise<void> {
  const base = binding?.baseEnvelope
  if (envelope.formatVersion === 1 && base?.formatVersion !== 2) return
  if (envelope.vaultId !== state.envelope.vaultId ||
      !(await verifySyncRevision(state.dek, envelope, revision, base?.formatVersion === 2 ? base.syncRevision : undefined))) {
    if (binding && envelope.vaultId === state.envelope.vaultId && await isRolledBack(state, envelope, revision, binding)) throw new ServerRolledBack()
    throw new Error(t('同期サーバーのリビジョンを確認できませんでした。'))
  }
}

/** Genuine content of this vault that is older than `binding`, or another save under the same revision. */
async function isRolledBack(state: SpaceSession, envelope: VaultEnvelope, revision: number, binding: SpaceBinding): Promise<boolean> {
  if (revision > binding.remoteRevision) return false
  if (envelope.formatVersion === 1) return binding.baseEnvelope?.formatVersion !== 2 && revision < binding.remoteRevision
  return await verifySyncRevision(state.dek, envelope, revision) && (revision < binding.remoteRevision ||
    (binding.baseEnvelope?.formatVersion === 2 && envelope.syncRevision?.mac !== binding.baseEnvelope.syncRevision?.mac))
}

async function envelopeForSyncWrite(
  state: SpaceSession,
  envelope: VaultEnvelope,
  remoteRevision: number,
): Promise<VaultEnvelope> {
  if (envelope.formatVersion === 1) {
    const document = await decryptVaultEnvelope(envelope, state.dek)
    envelope = await encryptVaultDocument(document, state.dek, envelope.wrappedKeys, envelope.kdf, 2)
  }
  return withSyncRevision(state.dek, envelope, remoteRevision + 1)
}

/** Another device may save between HEAD and GET, so a newer revision is fine; an older one or a broken body is not. */
export function checkedPull(received: RemoteSpace, spaceId: string, headRevision: number): RemoteSpace & { envelope: VaultEnvelope } {
  if (!isVaultEnvelope(received.envelope, spaceId) || !Number.isSafeInteger(received.revision) ||
      received.revision < headRevision || received.payloadHash !== received.envelope.payloadHash) {
    throw new Error(t('同期サーバーの暗号文形式が正しくありません。'))
  }
  return { ...received, envelope: received.envelope }
}

const SIZE_WARNING_SHARE = 0.8
/** What each server said it takes for one Vault. Asked once while the app runs. */
const envelopeLimits = new Map<string, number>()

function rememberEnvelopeLimit(baseUrl: string, limit: unknown): void {
  if (typeof limit === 'number' && Number.isSafeInteger(limit) && limit > 0) envelopeLimits.set(baseUrl, limit)
}

async function envelopeLimit(baseUrl: string): Promise<number | undefined> {
  if (!envelopeLimits.has(baseUrl)) {
    try { await assertServerCompatibility(baseUrl) } catch { /* The warning is an extra. The synchronization goes on without it. */ }
  }
  return envelopeLimits.get(baseUrl)
}

/** The fullest Vault this person can make smaller, when it is worth telling them about. */
async function vaultSizeWarning(session: VaultSession, baseUrl: string, blocked: boolean): Promise<VaultSizeWarning | undefined> {
  const { role } = session.identity
  const [fullest] = SPACE_KINDS.filter(kind => kind === 'personal' || role === 'owner' || role === 'manager')
    .map(space => ({ space, used: JSON.stringify(session[space].envelope).length })).sort((a, b) => b.used - a.used)
  const limit = await envelopeLimit(baseUrl)
  if (!blocked && (limit === undefined || fullest.used < limit * SIZE_WARNING_SHARE)) return undefined
  return { ...fullest, blocked, ...(limit === undefined ? {} : { limit }) }
}

async function sizeWarningAfterError(error: unknown, session: VaultSession, baseUrl: string): Promise<Pick<VaultSyncResult, 'sizeWarning'>> {
  if (!(error instanceof SyncHttpError) || error.status !== 413) return {}
  return { sizeWarning: await vaultSizeWarning(session, baseUrl, true) }
}

async function assertServerCompatibility(baseUrl: string): Promise<void> {
  const apiRoot = baseUrl.endsWith('/api') ? baseUrl : `${baseUrl}/api`
  const response = await fetch(`${apiRoot}/v1/meta`, { headers: { Accept: 'application/json' }, signal: requestSignal() })
  if (!response.ok) throw new Error(t('同期サーバーの互換情報を取得できません ({status})', { status: response.status }))
  const meta = await response.json() as { apiVersion?: number; compatibleClientVersions?: number[]; maxEnvelopeBytes?: unknown }
  if (meta.apiVersion !== 1 || !meta.compatibleClientVersions?.includes(1)) {
    throw new Error(t('この同期サーバーとは互換性がありません。'))
  }
  rememberEnvelopeLimit(baseUrl, meta.maxEnvelopeBytes)
}

export async function configureVaultSync(
  baseUrlInput: string,
  deviceToken: string,
  session: VaultSession,
  localBootstrapSigner?: VerifiedOwnerRotationSigner,
  bootstrapDeviceId?: string,
): Promise<VaultSyncConfigurationResult> {
  if (localBootstrapSigner) assertOwnerRotationSigner(localBootstrapSigner, session.identity)
  const baseUrl = normalizeBaseUrl(baseUrlInput)
  if (deviceToken.trim().length < 32) throw new Error(t('端末トークンが短すぎます。'))
  await assertServerCompatibility(baseUrl)
  const transport = new HttpEncryptedSyncTransport(baseUrl)
  const bindings = {} as Record<SpaceKind, SpaceBinding>
  await assertSessionIsStored(session)
  const configured: VaultSession = { ...session }
  let replacedEnvelope = false
  let needsMerge = false
  const adoptedDocuments = new Map<SpaceKind, VaultDocument>()
  const previous = await readVaultSyncConfig(session)
  if (previous?.bootstrapCredential?.candidate) {
    throw new Error(t('初回設定の接続情報を確認中です。先に同期してください。'))
  }
  const ownerRotationSigner = previous?.ownerRotationSigner ?? localBootstrapSigner
  if (ownerRotationSigner && localBootstrapSigner && !sameVaultRotationSigner(ownerRotationSigner, localBootstrapSigner)) {
    throw new Error('VAULT_ROTATION_OWNER_SIGNER_MISMATCH')
  }
  const initialTrust: NonNullable<VaultSyncConfig['initialTrust']> = { ...previous?.initialTrust }

  for (const kind of SPACE_KINDS) {
    const state = session[kind]
    let known = previous?.spaces[kind]
    const localProof = state.envelope.syncRevision
    if (!known && state.envelope.formatVersion === 2 && localProof) {
      await assertAuthenticatedSyncRevision(state, state.envelope, localProof.revision)
      known = { remoteRevision: localProof.revision, payloadHash: state.envelope.payloadHash, baseEnvelope: state.envelope }
    }
    let remoteRevision: number
    let baseEnvelope = state.envelope
    try {
      remoteRevision = await transport.head(session.identity.spaceIds[kind], deviceToken.trim())
      const remote = checkedPull(await transport.pull(session.identity.spaceIds[kind], deviceToken.trim()), state.envelope.spaceId, remoteRevision)
      remoteRevision = remote.revision
      if (known && remoteRevision < known.remoteRevision) {
        throw new ServerRolledBack()
      }
      await assertAuthenticatedSyncRevision(state, remote.envelope, remote.revision, known)
      assertMatchingSyncKdf(state.envelope.kdf, remote.envelope.kdf)
      if (kind === 'shared') await assertOwnSharedWrap(session, state.envelope, remote.envelope)
      else assertMatchingLegacyUserWrap(state.envelope, remote.envelope, session.identity.userId)
      if (!sameEncryptedEnvelope(remote.envelope, state.envelope)) {
        if (remote.envelope.vaultId !== state.envelope.vaultId) {
          throw new Error((kind === 'shared' ? t('共有領域には別の同期データがあります。上書きせず停止しました。') : t('個人領域には別の同期データがあります。上書きせず停止しました。')))
        }
        await assertAuthenticNewerWraps(state.envelope.wrappedKeys, remote.envelope.wrappedKeys, state.dek, spaceTagContext(state.envelope))
        let document: VaultDocument
        try {
          document = await decryptVaultEnvelope(remote.envelope, state.dek)
          // Besides the cryptographic envelope/document binding, reject an invalid entry tree before adoption.
          mergeVaultDocuments(document, document, document)
        } catch {
          throw new Error((kind === 'shared' ? t('共有領域には別の同期データがあります。上書きせず停止しました。') : t('個人領域には別の同期データがあります。上書きせず停止しました。')))
        }
        if (!known) {
          initialTrust[kind] = { revision: remote.revision, payloadHash: remote.payloadHash, recordedAt: new Date().toISOString() }
        }
        if (remote.payloadHash !== state.envelope.payloadHash &&
            (!known?.baseEnvelope || !sameEncryptedEnvelope(state.envelope, known.baseEnvelope))) {
          // Taking the server's copy here would drop edits made on this device. Leave the binding where it was, so
          // that the next synchronization sees both sides; without a common ancestor it asks which one to keep.
          bindings[kind] = known ?? { remoteRevision: 0, payloadHash: '' }
          needsMerge = true
          continue
        }
        adoptedDocuments.set(kind, document)
        replacedEnvelope = true
      }
      baseEnvelope = remote.envelope
      configured[kind] = { ...state, envelope: remote.envelope, revision: remote.revision }
      if (!known) {
        initialTrust[kind] = { revision: remote.revision, payloadHash: remote.payloadHash, recordedAt: new Date().toISOString() }
      }
    } catch (error) {
      if (!(error instanceof SyncHttpError) || error.status !== 404) throw error
      if (known?.baseEnvelope?.formatVersion === 2) throw error
      const spaceId = session.identity.spaceIds[kind]
      const outgoing = await envelopeForSyncWrite(state, state.envelope, 0)
      remoteRevision = await transport.create(kind, spaceId, deviceToken.trim(), outgoing)
      baseEnvelope = await verifyCommittedEnvelope(transport, state.dek, spaceId, deviceToken.trim(), remoteRevision, outgoing)
      configured[kind] = { ...state, envelope: baseEnvelope, revision: Math.max(state.revision, remoteRevision) }
      replacedEnvelope = true
    }
    bindings[kind] = { remoteRevision, payloadHash: baseEnvelope.payloadHash, baseEnvelope }
  }

  const config: VaultSyncConfig = {
    version: 1, baseUrl, deviceToken: deviceToken.trim(), spaces: bindings,
    ...(Object.keys(initialTrust).length ? { initialTrust } : {}),
    ...(ownerRotationSigner ? { ownerRotationSigner } : {}),
    ...(previous?.revocationHistoryOrigin ? { revocationHistoryOrigin: previous.revocationHistoryOrigin } : {}),
    ...(previous?.bootstrapCredentialNotice ? { bootstrapCredentialNotice: previous.bootstrapCredentialNotice } : {}),
    ...(bootstrapDeviceId ? { bootstrapCredential: { deviceId: bootstrapDeviceId } }
      : previous?.baseUrl === baseUrl && previous.deviceToken === deviceToken.trim() && previous.bootstrapCredential
        ? { bootstrapCredential: previous.bootstrapCredential } : {}),
  }
  if (replacedEnvelope) {
    await replaceConfiguredSession(config, configured)
    // Keep the already-unlocked caller on the exact ciphertext that was committed locally.
    session.shared = configured.shared
    session.personal = configured.personal
  } else {
    await storeConfig(config, session)
  }
  return {
    config,
    session,
    needsMerge,
    ...(adoptedDocuments.size > 0
      ? { entries: [...adoptedDocuments.entries()].flatMap(([kind, document]) => viewEntriesFromDocument(document, kind)),
          replacedSpaces: [...adoptedDocuments.keys()] }
      : {}),
  }
}

/**
 * Persists the pairing token under the personal Space DEK before the one-time
 * pairing is acknowledged. No plaintext device token is written to IndexedDB.
 */
export async function storePairedVaultSyncConfig(
  baseUrlInput: string,
  deviceToken: string,
  session: VaultSession,
  ownerRotationSigner?: VerifiedOwnerRotationSigner,
  remoteShared?: VaultEnvelope,
  remotePersonal?: VaultEnvelope,
  revocationHistoryOrigin?: VerifiedOwnerRotationSigner,
): Promise<VaultSyncConfig> {
  if (ownerRotationSigner !== undefined) assertOwnerRotationSigner(ownerRotationSigner, session.identity)
  const baseUrl = normalizeBaseUrl(baseUrlInput)
  if (deviceToken.trim().length < 32) throw new Error(t('端末トークンが短すぎます。'))
  const spaces = {} as Record<SpaceKind, SpaceBinding>
  for (const kind of SPACE_KINDS) {
    const state = session[kind]
    const baseEnvelope = (kind === 'shared' ? remoteShared : remotePersonal) ?? state.envelope
    await assertAuthenticatedSyncRevision(state, baseEnvelope, state.revision)
    spaces[kind] = {
      remoteRevision: state.revision,
      payloadHash: state.envelope.payloadHash,
      baseEnvelope,
    }
  }
  const config: VaultSyncConfig = {
    version: 1, baseUrl, deviceToken: deviceToken.trim(), spaces,
    ...(ownerRotationSigner ? { ownerRotationSigner } : {}),
    ...(revocationHistoryOrigin ? { revocationHistoryOrigin } : {}),
  }
  await storeConfig(config, session)
  return config
}

export async function verifyPairedVaultSyncBaseline(
  session: VaultSession, receivedSigner?: VerifiedOwnerRotationSigner,
  remoteShared?: VaultEnvelope,
  remotePersonal?: VaultEnvelope,
): Promise<VerifiedOwnerRotationSigner | undefined> {
  const previous = await readVaultSyncConfig(session)
  const existingSigner = previous?.ownerRotationSigner
  if (existingSigner) {
    assertOwnerRotationSigner(existingSigner, session.identity)
    if (receivedSigner && !sameVaultRotationSigner(existingSigner, receivedSigner)) {
      throw new Error('VAULT_ROTATION_OWNER_SIGNER_MISMATCH')
    }
  }
  for (const kind of SPACE_KINDS) {
    const state = session[kind]
    const envelope = (kind === 'shared' ? remoteShared : remotePersonal) ?? state.envelope
    const binding = previous?.spaces[kind]
    if (binding && (state.revision < binding.remoteRevision ||
        (state.revision === binding.remoteRevision && binding.baseEnvelope &&
          !sameEncryptedEnvelope(envelope, binding.baseEnvelope)))) {
      throw new Error(t('同期サーバーのリビジョンを確認できませんでした。'))
    }
    await assertAuthenticatedSyncRevision(state, envelope, state.revision, binding)
  }
  return existingSigner ?? receivedSigner
}

async function decodePulledSpace(
  kind: SpaceKind,
  state: SpaceSession,
  spaceId: string,
  remote: RemoteSpace,
): Promise<{ state: SpaceSession; entries: VaultEntry[]; binding: SpaceBinding }> {
  if (!isVaultEnvelope(remote.envelope, spaceId)) throw new Error(t('同期サーバーの暗号文形式が正しくありません。'))
  const document = await decryptVaultEnvelope(remote.envelope, state.dek)
  const next = { ...state, envelope: remote.envelope, revision: state.revision + 1 }
  return {
    state: next,
    entries: viewEntriesFromDocument(document, kind),
    binding: { remoteRevision: remote.revision, payloadHash: remote.payloadHash, baseEnvelope: remote.envelope },
  }
}

function sameKdf(left: VaultEnvelope['kdf'] | undefined, right: VaultEnvelope['kdf'] | undefined): boolean {
  if (!left || !right) return left === right
  return left.name === right.name && left.salt === right.salt &&
    left.userKekSalt === right.userKekSalt && left.memoryKiB === right.memoryKiB &&
    left.iterations === right.iterations && left.parallelism === right.parallelism
}

export function assertMatchingSyncKdf(local: VaultEnvelope['kdf'], remote: VaultEnvelope['kdf']): void {
  if (!sameKdf(local, remote)) {
    throw new Error(t('同期先の鍵導出設定が一致しません。暗号文を取り込まずに同期を止めました。'))
  }
}

function sameWrapWithoutRecipientProof(left: WrappedSpaceKey, right: WrappedSpaceKey): boolean {
  return left.recipientType === right.recipientType && left.recipientId === right.recipientId &&
    left.algorithm === right.algorithm && left.iv === right.iv && left.ciphertext === right.ciphertext &&
    (left.generation ?? 0) === (right.generation ?? 0) && sameKdf(left.kdf, right.kdf) &&
    (left.rewrapTag ?? null) === (right.rewrapTag ?? null)
}

function sameWrappedKey(left: WrappedSpaceKey, right: WrappedSpaceKey): boolean {
  return sameWrapWithoutRecipientProof(left, right) && left.recipientProof === right.recipientProof
}

export const UNVERIFIED_RECIPIENT_PROOF = tKey('同期先の解錠鍵の包みを確かめられなかったため、この端末の物を使い続けています')

export class UnverifiedRecipientProof extends Error {
  constructor() {
    super(t(UNVERIFIED_RECIPIENT_PROOF))
    this.name = 'UnverifiedRecipientProof'
  }
}

function recipientProofContext(session: VaultSession, envelope: VaultEnvelope) {
  return { organizationId: session.identity.organizationId, ...spaceTagContext(envelope) }
}

async function assertOwnSharedWrap(session: VaultSession, local: VaultEnvelope, remote: VaultEnvelope): Promise<void> {
  const isOwn = (wrap: WrappedSpaceKey) => wrap.recipientType === 'user' && wrap.recipientId === session.identity.userId
  const previous = local.wrappedKeys.find(isOwn)
  const candidates = remote.wrappedKeys.filter(isOwn)
  const [candidate] = candidates
  if (!candidate && !previous) return
  if (!candidate || candidates.length !== 1 || local.vaultId !== remote.vaultId ||
      (previous && wrappedGeneration(candidate) < wrappedGeneration(previous))) throw new UnverifiedRecipientProof()
  if (previous && wrappedGeneration(candidate) === wrappedGeneration(previous) &&
      !sameWrapWithoutRecipientProof(previous, candidate)) throw new UnverifiedRecipientProof()
  if (candidate.recipientProof === undefined && previous?.recipientProof === undefined &&
      previous && sameWrapWithoutRecipientProof(previous, candidate)) return
  if (!await verifyRecipientProof(session.personal.dek, recipientProofContext(session, remote), candidate)) {
    throw new UnverifiedRecipientProof()
  }
}

function localOnlyUserWrap(state: SpaceSession, binding: SpaceBinding, userId: string): WrappedSpaceKey | undefined {
  const isUser = (wrap: WrappedSpaceKey) => wrap.recipientType === 'user' && wrap.recipientId === userId
  if (!binding.baseEnvelope || binding.baseEnvelope.wrappedKeys.some(isUser)) return undefined
  return state.envelope.wrappedKeys.find(isUser)
}

function withLocalUserWrap(state: SpaceSession, wrap: WrappedSpaceKey | undefined): SpaceSession {
  if (!wrap || state.envelope.wrappedKeys.some(key => key.recipientType === wrap.recipientType && key.recipientId === wrap.recipientId)) {
    return state
  }
  return { ...state, envelope: { ...state.envelope, wrappedKeys: [...state.envelope.wrappedKeys, wrap] } }
}

export class LegacySyncWrapMismatch extends Error {
  constructor() {
    super(t('同期先の鍵が手元と合いません。手元の金庫はそのまま使えます'))
    this.name = 'LegacySyncWrapMismatch'
  }
}

export function assertMatchingLegacyUserWrap(local: VaultEnvelope, remote: VaultEnvelope, userId: string): void {
  if (remote.formatVersion !== 1) return
  const isCurrentUser = (wrap: WrappedSpaceKey) => wrap.recipientType === 'user' && wrap.recipientId === userId
  const localWrap = local.wrappedKeys.find(isCurrentUser)
  if (!localWrap || wrappedGeneration(localWrap) !== 0) return
  const remoteWraps = remote.wrappedKeys.filter(isCurrentUser)
  const [remoteWrap] = remoteWraps
  if (!remoteWrap || remoteWraps.length !== 1 || !sameWrappedKey(localWrap, remoteWrap)) {
    throw new LegacySyncWrapMismatch()
  }
}

export const UNVERIFIED_REWRAP_LABEL = tKey('同期サーバーにある解錠鍵の包みを確かめられませんでした。取り込まずに止めました。')

/**
 * Before any newer wrap from the server is adopted, its DEK tag must verify. A device token
 * alone cannot make that tag, so a garbage wrap pushed with a stolen token is never adopted.
 * Generation-zero wraps predate rewrapping and carry no tag.
 */
async function assertAuthenticNewerWraps(
  local: WrappedSpaceKey[],
  remote: WrappedSpaceKey[],
  dek: Uint8Array,
  context: RewrapTagContext,
): Promise<void> {
  for (const wrapped of remote) {
    const generation = wrappedGeneration(wrapped)
    if (generation === 0) continue
    const current = local.find((item) => item.recipientType === wrapped.recipientType && item.recipientId === wrapped.recipientId)
    if (current && (sameWrappedKey(current, wrapped) || wrappedGeneration(current) > generation)) continue
    if (!await verifyRewrapTag(dek, context, wrapped)) throw new Error(t(UNVERIFIED_REWRAP_LABEL))
  }
}

function spaceTagContext(envelope: VaultEnvelope): RewrapTagContext {
  return { vaultId: envelope.vaultId, spaceId: envelope.spaceId }
}

function wrappedGeneration(value: WrappedSpaceKey): number {
  const generation = value.generation ?? 0
  if (!Number.isSafeInteger(generation) || generation < 0) throw new Error(t('鍵の包みの世代が正しくありません。'))
  return generation
}

function assertManagementWrappedKey(value: WrappedSpaceKey, userId: string): void {
  if (!value || value.recipientType !== 'user' || value.recipientId !== userId || value.algorithm !== 'AES-GCM' ||
      fromBase64Url(value.iv).length !== 12 || fromBase64Url(value.ciphertext).length !== 48) {
    throw new Error(t('同期サーバーの会社管理鍵情報が正しくありません。'))
  }
  wrappedGeneration(value)
}

function ownUserWrappedKey(envelope: VaultEnvelope, userId: string): WrappedSpaceKey {
  const matches = envelope.wrappedKeys.filter((wrapped) =>
    wrapped.recipientType === 'user' && wrapped.recipientId === userId)
  if (matches.length !== 1) throw new Error(t('この利用者の鍵の包みが正しくありません。'))
  return matches[0]!
}

/** Keeps the newest per-recipient wrapper so an old device cannot restore an exposed unlock key. */
export function mergeWrappedKeysForSync(left: WrappedSpaceKey[], right: WrappedSpaceKey[]): WrappedSpaceKey[] {
  const selected = new Map<string, WrappedSpaceKey>()
  for (const wrapped of [...left, ...right]) {
    const id = `${wrapped.recipientType}\0${wrapped.recipientId}`
    const current = selected.get(id)
    if (!current) { selected.set(id, wrapped); continue }
    const currentGeneration = wrappedGeneration(current)
    const candidateGeneration = wrappedGeneration(wrapped)
    if (candidateGeneration === currentGeneration) {
      if (sameWrapWithoutRecipientProof(current, wrapped) && (!current.recipientProof || !wrapped.recipientProof)) {
        if (wrapped.recipientProof) selected.set(id, wrapped)
        continue
      }
      if (!sameWrappedKey(current, wrapped)) throw new Error(t('同じ世代に異なる鍵の包みがあります。同期を止めました。'))
      continue
    }
    if (candidateGeneration > currentGeneration) selected.set(id, wrapped)
  }
  return [...selected.values()].map((wrapped) => ({ ...wrapped, ...(wrapped.kdf ? { kdf: { ...wrapped.kdf } } : {}) }))
}

async function synchronizeManagementWrap(
  session: VaultSession,
  checkpoint: SyncCheckpoint,
  transport: HttpEncryptedSyncTransport,
): Promise<void> {
  const local = checkpoint.metadata.wrappedManagementKey
  if (!local) return
  assertManagementWrappedKey(local, checkpoint.metadata.userId)
  const remote = await transport.pullManagementWrap(checkpoint.config.deviceToken)
  assertManagementWrappedKey(remote, checkpoint.metadata.userId)
  if (sameWrappedKey(local, remote)) return
  const localGeneration = wrappedGeneration(local)
  const remoteGeneration = wrappedGeneration(remote)
  if (localGeneration === remoteGeneration) throw new Error(t('同じ世代に異なる会社管理鍵の包みがあります。同期を止めました。'))
  if (localGeneration > remoteGeneration) throw new Error(t('会社管理鍵の包みを一括更新できませんでした。'))
  await assertAuthenticNewerWraps([local], [remote], session.personal.dek, managementRewrapContext(session.identity.organizationId))
  const replacement = { ...checkpoint.metadata, wrappedManagementKey: remote, savedAt: new Date().toISOString() }
  await indexedDbEncryptedVaultStore.replaceMetadata(checkpoint.metadata, replacement)
  checkpoint.metadata = replacement
}

async function clearPendingUnlockKeyChange(checkpoint: SyncCheckpoint): Promise<void> {
  if (!checkpoint.metadata.pendingUnlockKeyChange) return
  const { pendingUnlockKeyChange: _pending, ...current } = checkpoint.metadata
  const replacement = { ...current, savedAt: new Date().toISOString() } as SyncCheckpoint['metadata']
  await indexedDbEncryptedVaultStore.replaceMetadata(checkpoint.metadata, replacement)
  checkpoint.metadata = replacement
}

export const REWRAPPED_AFTER_OTHER_DEVICE_LABEL =
  tKey('別の端末でも解錠の鍵が変わっていました。この端末で決めた新しい鍵に揃えました。')

interface UnlockKeyWraps {
  shared: WrappedSpaceKey
  personal: WrappedSpaceKey
  management?: WrappedSpaceKey
}

/** Sends one atomic replacement and checks that the server stored exactly these generations. */
async function sendUnlockKeyWraps(
  session: VaultSession,
  token: string,
  transport: HttpEncryptedSyncTransport,
  wraps: UnlockKeyWraps,
  expected: { shared: number; personal: number; management?: number },
  snapshots: Record<SpaceKind, SpaceBinding>,
): Promise<void> {
  async function prepare(kind: SpaceKind) {
    const request = { spaceId: session.identity.spaceIds[kind], expectedGeneration: expected[kind], wrappedKey: wraps[kind] }
    const { baseEnvelope, remoteRevision } = snapshots[kind]
    if (baseEnvelope?.formatVersion !== 2) return { request, signed: undefined }
    const state = session[kind]
    await assertAuthenticatedSyncRevision(state, baseEnvelope, remoteRevision)
    const currentWrap = ownUserWrappedKey(baseEnvelope, session.identity.userId)
    const wrappedKeys = baseEnvelope.wrappedKeys.map((wrapped) => wrapped === currentWrap ? wraps[kind] : wrapped)
    const signed = await withSyncRevision(state.dek, { ...baseEnvelope, wrappedKeys }, remoteRevision + 1)
    return { request: { ...request, expectedRevision: remoteRevision, syncRevision: signed.syncRevision }, signed }
  }
  const [shared, personal] = await Promise.all([prepare('shared'), prepare('personal')])
  const update = {
    shared: shared.request,
    personal: personal.request,
    ...(wraps.management && expected.management !== undefined
      ? { management: { expectedGeneration: expected.management, wrappedKey: wraps.management } } : {}),
  }
  const prepared = { shared, personal }
  let stored: Awaited<ReturnType<HttpEncryptedSyncTransport['replaceUnlockKeyWraps']>>
  try {
    stored = await transport.replaceUnlockKeyWraps(token, update)
  } catch (error) {
    const uncertain = error instanceof TypeError || error instanceof SyntaxError ||
      (error instanceof SyncHttpError && (error.status === 409 || error.status >= 500))
    if (!uncertain || (!shared.signed && !personal.signed)) throw error

    // A lost response can follow a committed transaction. Compare every submitted wrap before promoting locally.
    const management = update.management
    const confirmed = await Promise.all([
      ...SPACE_KINDS.map(async (kind) => {
        const { signed, request } = prepared[kind]
        if (signed?.syncRevision) {
          await verifyCommittedEnvelope(transport, session[kind].dek, request.spaceId, token, signed.syncRevision.revision, signed)
          return true
        }
        const remote = await transport.pull(request.spaceId, token)
        return isVaultEnvelope(remote.envelope, request.spaceId) && remote.envelope.formatVersion === 1 &&
          remote.payloadHash === remote.envelope.payloadHash &&
          sameWrappedKey(ownUserWrappedKey(remote.envelope, session.identity.userId), request.wrappedKey)
      }),
      ...(management ? [transport.pullManagementWrap(token).then((remote) =>
        sameWrappedKey(remote, management.wrappedKey))] : []),
    ]).then((results) => results.every(Boolean), () => false)
    if (!confirmed) throw error
    return
  }
  for (const kind of SPACE_KINDS) {
    if (stored.spaces[kind].generation !== wrappedGeneration(wraps[kind])) {
      throw new Error(t('解錠鍵の包みの保存結果を確認できませんでした。'))
    }
    const { signed } = prepared[kind]
    if (signed) {
      await verifyCommittedEnvelope(transport, session[kind].dek, signed.spaceId, token, stored.spaces[kind].revision, signed)
    }
  }
  if (wraps.management && stored.managementGeneration !== wrappedGeneration(wraps.management)) {
    throw new Error(t('会社管理鍵の包みの保存結果を確認できませんでした。'))
  }
}

/**
 * Another device of this user changed the unlock key while this device's change was still pending.
 * The server's wraps are adopted only after their DEK tag verifies; this device's new wraps are then
 * restamped one generation above them (the AES-GCM wrap does not bind the generation, the tag does),
 * committed locally in one CAS transaction, and sent with the server's generations as the expectation.
 */
async function rewrapAboveOtherDevice(
  session: VaultSession,
  checkpoint: SyncCheckpoint,
  transport: HttpEncryptedSyncTransport,
  remote: { shared: WrappedSpaceKey; personal: WrappedSpaceKey; management?: WrappedSpaceKey },
  snapshots: Record<SpaceKind, SpaceBinding>,
): Promise<void> {
  const userId = session.identity.userId
  const wraps = {} as UnlockKeyWraps
  const replacementRecords: StoredCipherEnvelope[] = []
  const expectedRecords: StoredCipherEnvelope[] = []
  for (const kind of SPACE_KINDS) {
    const state = session[kind]
    const context = spaceTagContext(state.envelope)
    const localWrap = ownUserWrappedKey(state.envelope, userId)
    await assertAuthenticNewerWraps([localWrap], [remote[kind]], state.dek, context)
    wraps[kind] = await withRewrapTag(state.dek, context, { ...localWrap, generation: wrappedGeneration(remote[kind]) + 1 })
    if (kind === 'shared') wraps.shared = await withRecipientProof(
      session.personal.dek, recipientProofContext(session, state.envelope), wraps.shared,
    )
    const stored = await indexedDbEncryptedVaultStore.get(state.envelope.spaceId)
    if (!stored || stored.revision !== state.revision || !sameEncryptedEnvelope(stored.envelope, state.envelope)) {
      throw new LocalVaultWriteConflict(t('端末内の金庫が更新されました。'))
    }
    expectedRecords.push(stored)
    replacementRecords.push({ ...stored, revision: stored.revision + 1, savedAt: new Date().toISOString(), envelope: {
      ...stored.envelope,
      wrappedKeys: stored.envelope.wrappedKeys.map((wrapped) => wrapped.recipientType === 'user' && wrapped.recipientId === userId
        ? wraps[kind] : { ...wrapped }),
    } })
  }
  const localManagement = checkpoint.metadata.wrappedManagementKey
  if (localManagement && remote.management) {
    const context = managementRewrapContext(session.identity.organizationId)
    await assertAuthenticNewerWraps([localManagement], [remote.management], session.personal.dek, context)
    wraps.management = await withRewrapTag(session.personal.dek, context,
      { ...localManagement, generation: wrappedGeneration(remote.management) + 1 })
  }
  const replacementMetadata = { ...checkpoint.metadata, ...(wraps.management ? { wrappedManagementKey: wraps.management } : {}),
    savedAt: new Date().toISOString() }
  const stageId = crypto.randomUUID()
  await stageUnlockKeyChange({ id: stageId, expectedRecords, replacementRecords, expectedMetadata: checkpoint.metadata,
    replacementMetadata, createdAt: replacementMetadata.savedAt })
  try {
    await promoteUnlockKeyChange(stageId)
  } catch (error) {
    await discardUnlockKeyChangeStage(stageId).catch(() => undefined)
    throw error
  }
  checkpoint.metadata = replacementMetadata
  for (const [index, kind] of SPACE_KINDS.entries()) {
    session[kind] = { ...session[kind], envelope: replacementRecords[index]!.envelope, revision: replacementRecords[index]!.revision }
  }
  await sendUnlockKeyWraps(session, checkpoint.config.deviceToken, transport, wraps, {
    shared: wrappedGeneration(remote.shared), personal: wrappedGeneration(remote.personal),
    ...(wraps.management && remote.management ? { management: wrappedGeneration(remote.management) } : {}),
  }, snapshots)
}

/** Returns true when this device's pending change had to be rewrapped above another device's change. */
async function pushUnlockKeyWrapsIfNeeded(
  session: VaultSession,
  checkpoint: SyncCheckpoint,
  transport: HttpEncryptedSyncTransport,
): Promise<boolean> {
  const localDifferences = SPACE_KINDS.map((kind) => {
    const base = checkpoint.config.spaces[kind].baseEnvelope
    if (!base || !isVaultEnvelope(base, session.identity.spaceIds[kind])) return 0
    const localWrap = session[kind].envelope.wrappedKeys.find((wrapped) =>
      wrapped.recipientType === 'user' && wrapped.recipientId === session.identity.userId)
    const baseWrap = base.wrappedKeys.find((wrapped) =>
      wrapped.recipientType === 'user' && wrapped.recipientId === session.identity.userId)
    if (!localWrap || !baseWrap) return 0
    return wrappedGeneration(localWrap) - wrappedGeneration(baseWrap)
  })
  const hasLocalAdvance = localDifferences.some((difference) => difference > 0)
  const pending = checkpoint.metadata.pendingUnlockKeyChange === true
  if (!hasLocalAdvance && !pending) return false
  if (hasLocalAdvance && localDifferences.some((difference) => difference <= 0)) {
    throw new Error(t('解錠鍵の包みが二つの領域で同時に進んでいません。同期を止めました。'))
  }
  const remotes = await Promise.all(SPACE_KINDS.map(async (kind) => {
    const spaceId = session.identity.spaceIds[kind]
    const remote = await transport.pull(spaceId, checkpoint.config.deviceToken)
    if (!isVaultEnvelope(remote.envelope, spaceId) || remote.payloadHash !== remote.envelope.payloadHash) {
      throw new Error(t('同期サーバーの暗号文形式が正しくありません。'))
    }
    await assertAuthenticatedSyncRevision(session[kind], remote.envelope, remote.revision, checkpoint.config.spaces[kind])
    assertMatchingSyncKdf(session[kind].envelope.kdf, remote.envelope.kdf)
    if (kind === 'shared') await assertOwnSharedWrap(
      session, checkpoint.config.spaces.shared.baseEnvelope ?? session.shared.envelope, remote.envelope,
    )
    const localWrap = ownUserWrappedKey(session[kind].envelope, session.identity.userId)
    const remoteWrap = ownUserWrappedKey(remote.envelope, session.identity.userId)
    return { kind, spaceId, localWrap, remoteWrap, snapshot: {
      remoteRevision: remote.revision, payloadHash: remote.payloadHash, baseEnvelope: remote.envelope,
    } }
  }))
  const localManagement = checkpoint.metadata.wrappedManagementKey
  const remoteManagement = localManagement
    ? await transport.pullManagementWrap(checkpoint.config.deviceToken)
    : undefined
  if (localManagement) assertManagementWrappedKey(localManagement, checkpoint.metadata.userId)
  if (remoteManagement) assertManagementWrappedKey(remoteManagement, checkpoint.metadata.userId)
  const byKind = Object.fromEntries(remotes.map((value) => [value.kind, value])) as Record<
    'shared' | 'personal', (typeof remotes)[number]>
  const snapshots = { shared: byKind.shared.snapshot, personal: byKind.personal.snapshot }

  // The server already holds a different wrap at this device's generation or above: another device of
  // this user changed the key too. Only a still-pending local change is restamped above it.
  const pairs: Array<[WrappedSpaceKey, WrappedSpaceKey]> = remotes.map(({ localWrap, remoteWrap }) => [localWrap, remoteWrap])
  if (localManagement && remoteManagement) pairs.push([localManagement, remoteManagement])
  const overtaken = pairs.some(([local, remote]) =>
    !sameWrappedKey(local, remote) && wrappedGeneration(remote) >= wrappedGeneration(local))
  if (overtaken) {
    if (!pending) {
      if (pairs.some(([local, remote]) => wrappedGeneration(local) === wrappedGeneration(remote) && !sameWrappedKey(local, remote))) {
        throw new Error(t('同じ世代に異なる鍵の包みがあります。同期を止めました。'))
      }
      throw new Error(t('同期サーバーに新しい世代の解錠鍵があります。同期を止めました。'))
    }
    await rewrapAboveOtherDevice(session, checkpoint, transport, {
      shared: byKind.shared.remoteWrap, personal: byKind.personal.remoteWrap,
      ...(localManagement && remoteManagement ? { management: remoteManagement } : {}),
    }, snapshots)
    return true
  }

  const comparisons = pairs.map(([local, remote]) => wrappedGeneration(local) - wrappedGeneration(remote))
  if (comparisons.every((difference) => difference === 0)) return false
  if (comparisons.some((difference) => difference !== 1)) {
    throw new Error(t('解錠鍵の包みを一括更新できない世代差があります。同期を止めました。'))
  }
  await sendUnlockKeyWraps(session, checkpoint.config.deviceToken, transport, {
    shared: byKind.shared.localWrap, personal: byKind.personal.localWrap,
    ...(localManagement && remoteManagement ? { management: localManagement } : {}),
  }, {
    shared: wrappedGeneration(byKind.shared.remoteWrap), personal: wrappedGeneration(byKind.personal.remoteWrap),
    ...(localManagement && remoteManagement ? { management: wrappedGeneration(remoteManagement) } : {}),
  }, snapshots)
  return false
}

/** Imports from the server right before a key change, so the rewrap starts from the newest verified wraps. */
export async function synchronizeBeforeUnlockKeyChange(session: VaultSession): Promise<void> {
  const result = await synchronizeVault(session)
  if (result.state !== 'synced') {
    throw new Error(t('先に同期サーバーとの同期を済ませてください（{label}）。解錠の鍵は変えていません。', { label: result.label }))
  }
  await upgradeSyncedSpacesBeforeRewrap(result.session, SPACE_KINDS)
}

/**
 * Sends a key change to the server before the device commits it. Nothing is committed locally
 * unless this resolves, so a refused change never leaves this device ahead of the server.
 */
export async function submitUnlockKeyChange(
  session: VaultSession,
  wraps: UnlockKeyWraps,
  expected: { shared: number; personal: number; management?: number },
): Promise<void> {
  const checkpoint = await readSyncCheckpoint(session)
  if (!checkpoint) throw new Error(t('同期の設定を読めませんでした。解錠の鍵は変えていません。'))
  try {
    await sendUnlockKeyWraps(session, checkpoint.config.deviceToken, new HttpEncryptedSyncTransport(checkpoint.config.baseUrl),
      wraps, expected, checkpoint.config.spaces)
  } catch (error) {
    if (error instanceof SyncHttpError && error.status === 409) {
      throw new Error(t('別の端末で同時に解錠の鍵が変わりました。もう一度お試しください。解錠の鍵は変えていません。'))
    }
    const reason = classifyVaultSyncError(error, navigator.onLine).label
    throw new Error(t('同期サーバーが新しい解錠の鍵を受け付けませんでした（{reason}）。この端末でも変えていません。', { reason }))
  }
}

/** Merges only key wrappers; the encrypted document bytes and their hash remain unchanged. */
export function mergeEnvelopeWrappingForSync(base: VaultEnvelope, other: VaultEnvelope): VaultEnvelope {
  if (base.vaultId !== other.vaultId || base.spaceId !== other.spaceId) throw new Error(t('別の金庫の鍵は合成できません。'))
  return { ...base, wrappedKeys: mergeWrappedKeysForSync(base.wrappedKeys, other.wrappedKeys) }
}

function sameEncryptedEnvelope(left: VaultEnvelope, right: VaultEnvelope): boolean {
  const sameKdfValue = sameKdf(left.kdf, right.kdf)
  const sameWraps = left.wrappedKeys.length === right.wrappedKeys.length && left.wrappedKeys.every((wrapped, index) => {
    const other = right.wrappedKeys[index]
    return other !== undefined && sameWrappedKey(wrapped, other)
  })
  return left.format === right.format && left.formatVersion === right.formatVersion &&
    left.vaultId === right.vaultId && left.spaceId === right.spaceId && sameKdfValue && sameWraps &&
    left.payloadHash === right.payloadHash && left.payload.algorithm === right.payload.algorithm &&
    left.payload.iv === right.payload.iv && left.payload.ciphertext === right.payload.ciphertext
}

async function verifyCommittedEnvelope(
  transport: HttpEncryptedSyncTransport,
  dek: Uint8Array,
  spaceId: string,
  token: string,
  revision: number,
  expected: VaultEnvelope,
): Promise<VaultEnvelope> {
  const stored = await transport.pull(spaceId, token)
  if (stored.revision !== revision || stored.payloadHash !== expected.payloadHash ||
      !isVaultEnvelope(stored.envelope, spaceId) || !sameEncryptedEnvelope(stored.envelope, expected) ||
      (expected.formatVersion === 2 && (expected.syncRevision?.mac !== stored.envelope.syncRevision?.mac ||
        !(await verifySyncRevision(dek, stored.envelope, revision))))) {
    throw new SyncHttpError(409, t('保存直後に別の更新があり、書込み結果を確認できませんでした。'))
  }
  return stored.envelope
}

async function pushVerifiedEnvelope(
  transport: HttpEncryptedSyncTransport, dek: Uint8Array, token: string,
  expectedRevision: number, outgoing: VaultEnvelope,
): Promise<{ revision: number; committed: VaultEnvelope }> {
  const revision = expectedRevision + 1
  const readBack = () => verifyCommittedEnvelope(transport, dek, outgoing.spaceId, token, revision, outgoing)
  let reported: number
  try {
    reported = await transport.push(outgoing.spaceId, token, expectedRevision, outgoing)
  } catch (error) {
    const uncertain = error instanceof TypeError || error instanceof SyntaxError ||
      (error instanceof SyncHttpError && (error.status === 409 || error.status >= 500))
    if (!uncertain) throw error
    const committed = await readBack().catch(() => undefined)
    if (!committed) throw error
    return { revision, committed }
  }
  if (reported !== revision) {
    throw new SyncHttpError(409, t('保存直後に別の更新があり、書込み結果を確認できませんでした。'))
  }
  return { revision, committed: await readBack() }
}

/** Rewrap operations preserve ciphertext, so cut over the verified body before replacing its key wraps. */
export async function upgradeSyncedSpacesBeforeRewrap(
  session: VaultSession, kinds: readonly SpaceKind[],
): Promise<VaultSyncConfig> {
  const checkpoint = await readSyncCheckpoint(session)
  if (!checkpoint) throw new Error(t('同期未設定'))
  const { config } = checkpoint
  const transport = new HttpEncryptedSyncTransport(config.baseUrl)
  for (const kind of kinds) {
    const state = session[kind]
    const binding = config.spaces[kind]
    if (binding.baseEnvelope?.formatVersion === 2) continue
    if (!binding.baseEnvelope || !sameEncryptedEnvelope(state.envelope, binding.baseEnvelope)) {
      throw new Error(t('同期サーバーのリビジョンを確認できませんでした。'))
    }
    const outgoing = await envelopeForSyncWrite(state, binding.baseEnvelope, binding.remoteRevision)
    const { revision, committed } = await pushVerifiedEnvelope(
      transport, state.dek, config.deviceToken, binding.remoteRevision, outgoing)
    const next = { ...state, envelope: committed, revision: state.revision + 1 }
    config.spaces[kind] = { remoteRevision: revision, payloadHash: committed.payloadHash, baseEnvelope: committed }
    await checkpointSpace(checkpoint, session, state, next)
    session[kind] = next
  }
  return config
}

function conflictPath(space: SpaceKind, conflict: EntryMergeConflict): string {
  const documents = [conflict.local, conflict.remote, conflict.base]
  // This fallback includes a title only, never a credential field value.
  const title = documents.find((state) => state.kind === 'entry')
  const label = title?.kind === 'entry' ? title.entry.title : conflict.entryId
  return `${space === 'shared' ? t('共有') : t('個人')} / ${label}`
}

function describeConflicts(
  space: SpaceKind,
  conflicts: EntryMergeConflict[],
  documents: VaultDocument[],
): VaultSyncConflictDescriptor[] {
  return conflicts.map((conflict) => {
    let path = conflictPath(space, conflict)
    for (const document of documents) {
      if (!document.entries.some((entry) => entry.id === conflict.entryId)) continue
      try {
        path = `${space === 'shared' ? t('共有') : t('個人')} / ${getEntryPath(document.entries, conflict.entryId)}`
        break
      } catch { /* keep a non-secret title fallback */ }
    }
    return { space, entryId: conflict.entryId, fullPath: path, reason: conflict.reason,
      changedFields: [...conflict.changedFields] }
  })
}

function applyConflictChoices(
  pending: PendingVaultSyncConflict,
  choices: Record<string, VaultSyncConflictChoice>,
): VaultDocument {
  if (pending.mode === 'space') {
    const choice = choices['*']
    if (choice !== 'local' && choice !== 'remote') throw new Error(t('領域全体の解決方法が未選択です。'))
    return structuredClone(choice === 'local' ? pending.local : pending.remote)
  }
  const document = structuredClone(pending.provisional)
  const entries = new Map(document.entries.map((entry) => [entry.id, entry]))
  const tombstones = new Map(document.tombstones.map((item) => [item.entryId, item]))
  for (const conflict of pending.conflicts) {
    const choice = choices[conflict.entryId]
    if (choice !== 'local' && choice !== 'remote') throw new Error(t('競合 {entryId} の解決方法が未選択です。', { entryId: conflict.entryId }))
    const selected = choice === 'local' ? conflict.local : conflict.remote
    const provisional = entries.get(conflict.entryId)
    // 'entry' stands for the whole item, not for a field of that name.
    if (conflict.reason === 'concurrent-update' && !conflict.changedFields.includes('parentId') && !conflict.changedFields.includes('entry') &&
        provisional && selected.kind === 'entry') {
      for (const field of conflict.changedFields) {
        const [collection, itemId, property] = field.split('.')
        if ((collection === 'fields' || collection === 'urls') && itemId) {
          const current = provisional[collection]
          const selectedItem = selected.entry[collection].find((item) => item.id === itemId)
          const index = current.findIndex((item) => item.id === itemId)
          if (!property) {
            if (!selectedItem && index >= 0) current.splice(index, 1)
            else if (selectedItem && index >= 0) current[index] = structuredClone(selectedItem) as never
            else if (selectedItem) current.push(structuredClone(selectedItem) as never)
          } else if (selectedItem) {
            const currentItem = current[index] as unknown as Record<string, unknown> | undefined
            if (currentItem) currentItem[property] = (selectedItem as unknown as Record<string, unknown>)[property]
          }
        } else {
          ;(provisional as unknown as Record<string, unknown>)[field] =
            (selected.entry as unknown as Record<string, unknown>)[field]
        }
      }
      entries.set(conflict.entryId, provisional)
      continue
    }
    entries.delete(conflict.entryId)
    tombstones.delete(conflict.entryId)
    if (selected.kind === 'entry') entries.set(conflict.entryId, structuredClone(selected.entry))
    if (selected.kind === 'deleted') tombstones.set(conflict.entryId, structuredClone(selected.tombstone))
  }
  document.entries = [...entries.values()]
  document.tombstones = [...tombstones.values()]
  // Re-run core validation, including cycles created by a set of individual choices.
  mergeVaultDocuments(document, document, document)
  return document
}

async function commitBootstrapCredential(checkpoint: SyncCheckpoint, session: VaultSession, token: string): Promise<void> {
  checkpoint.config.deviceToken = token
  delete checkpoint.config.bootstrapCredential
  checkpoint.config.bootstrapCredentialNotice = { baseUrl: checkpoint.config.baseUrl, replacedAt: new Date().toISOString() }
  await checkpointSpace(checkpoint, session, session.personal)
}

async function checkBootstrapCandidate(checkpoint: SyncCheckpoint, session: VaultSession): Promise<boolean> {
  const pending = checkpoint.config.bootstrapCredential
  if (!pending?.candidate) return false
  const transport = new HttpEncryptedSyncTransport(checkpoint.config.baseUrl)
  try {
    await transport.acceptsBootstrapCredential(pending.candidate, pending.deviceId, AbortSignal.timeout(4_000))
  } catch (error) {
    if (error instanceof SyncHttpError && error.status === 401) return false
    throw error
  }
  await commitBootstrapCredential(checkpoint, session, pending.candidate)
  return true
}

export async function resumeBootstrapCredential(session: VaultSession): Promise<void> {
  const checkpoint = await readSyncCheckpoint(session)
  if (checkpoint) await checkBootstrapCandidate(checkpoint, session)
}

async function replaceBootstrapCredential(checkpoint: SyncCheckpoint, session: VaultSession, transport: HttpEncryptedSyncTransport): Promise<void> {
  const { config } = checkpoint
  const pending = config.bootstrapCredential
  const signer = config.ownerRotationSigner
  if (!pending || !signer || signer.deviceId !== pending.deviceId || session.identity.role !== 'owner' ||
      config.ownerRecoveryPending || config.ownerRevocationTrust?.ownerKeyRevoked ||
      await readBoundDeviceId(indexedDbDeviceLocalStore) !== pending.deviceId) return
  assertOwnerRotationSigner(signer, session.identity)
  const local = await readDeviceSigningPublicKey(indexedDbDeviceLocalStore, pending.deviceId)
  if (local.signingKeyId !== signer.keyId || local.keyGeneration !== signer.generation ||
      projectVerifiedEd25519Raw32(local.publicKeyBase64Url) !== signer.publicKey) return

  const replacementToken = pending.candidate ?? toBase64Url(randomBytes(32))
  const [previousTokenHash, replacementTokenHash] = await Promise.all(
    [config.deviceToken, replacementToken].map(async token => toBase64Url(await sha256(utf8(token)))),
  )
  const operationId = crypto.randomUUID()
  const expiresAt = Date.now() + 120_000
  const bytes = bootstrapCredentialReplacementBytes({
    organizationId: signer.organizationId, userId: signer.ownerUserId, deviceId: signer.deviceId,
    signingKeyId: signer.keyId, signingGeneration: signer.generation, operationId,
    previousTokenHash, replacementTokenHash, expiresAt,
  })
  const signature = await signWithEnrolledDeviceKey(indexedDbDeviceLocalStore, session.personal.dek, pending.deviceId, bytes)
  if (!signature || !await verifyUseOnlyDeviceSignature(signer.publicKey, bytes, signature)) return
  if (!pending.candidate) {
    pending.candidate = replacementToken
    // Persist under the personal DEK before the request can invalidate the old token.
    await checkpointSpace(checkpoint, session, session.personal)
  }

  try {
    await transport.replaceBootstrapCredential(config.deviceToken, { operationId, expiresAt, replacementToken, signature }, AbortSignal.timeout(4_000))
  } catch (error) {
    if (await checkBootstrapCandidate(checkpoint, session)) return
    // A server awaiting key confirmation, or an older server, leaves the original credential usable.
    if (error instanceof SyncHttpError && (error.status === 403 || error.status === 404)) return
    throw error
  }
  await commitBootstrapCredential(checkpoint, session, replacementToken)
}

/** Called after the existing recovery or Windows Hello unlock has verified the user. */
export async function recoverVaultDeviceIfNeeded(session: VaultSession, code?: string): Promise<void> {
  let ownerProofCommitted = false
  await navigator.locks.request('key-vault:recover-device', async () => {
    const checkpoint = await readSyncCheckpoint(session)
    if (!checkpoint) return
    const { config } = checkpoint
    if (await checkBootstrapCandidate(checkpoint, session)) return
    if (!config.pendingDeviceRecovery) {
      try {
        await new HttpEncryptedSyncTransport(config.baseUrl).head(
          session.identity.spaceIds.personal, config.deviceToken, AbortSignal.timeout(3_000),
        )
        return
      } catch (error) {
        if (!(error instanceof SyncHttpError) || error.status !== 401) throw error
      }
      config.pendingDeviceRecovery = {
        previousDeviceId: await readBoundDeviceId(indexedDbDeviceLocalStore),
        deviceId: crypto.randomUUID(),
        deviceToken: toBase64Url(randomBytes(32)),
      }
      await checkpointSpace(checkpoint, session, session.personal)
    }
    const replacement = config.pendingDeviceRecovery
    if (code && session.identity.role === 'owner' && !replacement.ownerRecovery) {
      const challenge = await readOwnerRecoveryChallenge(config.baseUrl, config.deviceToken).catch(error => {
        // The previous request may have completed before its response reached this device.
        if (error instanceof SyncHttpError && error.status === 401) return null
        throw error
      })
      const trusted = config.ownerRotationSigner
      const { organizationId, userId } = session.identity
      if (challenge && trusted && challenge.previousDeviceId === replacement.previousDeviceId &&
          challenge.previousDeviceId === trusted.deviceId && challenge.previousSigningKeyId === trusted.keyId &&
          challenge.previousPublicKey === trusted.publicKey &&
          challenge.recoveryPublicKey === await deriveOwnerRecoveryPublicKey(code, organizationId, userId)) {
        const { previousRevision, previousHash } = challenge
        const limit = await readRevocationHistoryHead(organizationId)
        if (limit && (previousRevision < limit.revision || (previousRevision === limit.revision && previousHash !== limit.hash))) {
          throw new Error('REVOCATION_HISTORY_LINK_INVALID')
        }
        await replaceRecoveredDeviceSigner(indexedDbDeviceLocalStore, session.personal.dek, replacement.previousDeviceId, replacement.deviceId)
        const signer = await readDeviceSigningPublicKey(indexedDbDeviceLocalStore, replacement.deviceId)
        const publicKey = projectVerifiedEd25519Raw32(signer.publicKeyBase64Url)
        const signature = await signOwnerRecoveryProof(code, {
          ...challenge, organizationId, userId, deviceId: replacement.deviceId, signingKeyId: signer.signingKeyId, publicKey,
        })
        replacement.ownerRecovery = { signingKeyId: signer.signingKeyId, publicKey, previousRevision, previousHash, signature }
        await checkpointSpace(checkpoint, session, session.personal)
      }
    }
    try {
      await recoverCurrentDevice(config.baseUrl, config.deviceToken, replacement)
    } catch (error) {
      if (error instanceof SyncHttpError && error.status === 409 && replacement.ownerRecovery) {
        // Retain the replacement identity so the next attempt can sign the newer history.
        delete replacement.ownerRecovery
        await checkpointSpace(checkpoint, session, session.personal)
      }
      throw error
    }
    await replaceRecoveredDeviceSigner(indexedDbDeviceLocalStore, session.personal.dek, replacement.previousDeviceId, replacement.deviceId)
    config.deviceToken = replacement.deviceToken
    delete config.bootstrapCredential
    if (session.identity.role === 'owner') {
      config.ownerRecoveryPending = true
      ownerProofCommitted = Boolean(replacement.ownerRecovery)
    }
    delete config.pendingDeviceRecovery
    await checkpointSpace(checkpoint, session, session.personal)
  })
  if (ownerProofCommitted) await refreshOwnerRevocationTrust(session, AbortSignal.timeout(4_000))
}

/** Another window may have replaced the key the settings are sealed with. Callers expect a state, not an exception. */
function unreadableSyncSettings(session: VaultSession): VaultSyncResult {
  return { session, state: 'error', label: t('同期の設定を読めません。施錠してから、もう一度解錠してください。') }
}

export async function synchronizeVault(session: VaultSession): Promise<VaultSyncResult> {
  let checkpoint: SyncCheckpoint | undefined
  try { checkpoint = await readSyncCheckpoint(session) } catch { return unreadableSyncSettings(session) }
  if (!checkpoint) return { session, state: 'unconfigured', label: t('同期未設定') }
  const { config } = checkpoint
  const transport = new HttpEncryptedSyncTransport(config.baseUrl)
  const next: VaultSession = { ...session }
  let pulledEntries: VaultEntry[] | undefined
  let sessionChanged = false
  let sharedRotationPending: SyncHttpError | undefined

  try {
    await assertSessionIsStored(session)
    await checkBootstrapCandidate(checkpoint, session)
    let rewrappedAboveOtherDevice = false
    try {
      rewrappedAboveOtherDevice = await pushUnlockKeyWrapsIfNeeded(next, checkpoint, transport)
      if (rewrappedAboveOtherDevice) sessionChanged = true
      await synchronizeManagementWrap(next, checkpoint, transport)
    } catch (error) {
      // After a restore the key wraps differ too; say what happened instead of naming the wrap.
      for (const kind of SPACE_KINDS) {
        const revision = await transport.head(session.identity.spaceIds[kind], config.deviceToken).catch(() => undefined)
        if (revision !== undefined && revision < config.spaces[kind].remoteRevision) throw new ServerRolledBack()
      }
      throw error
    }
    for (const kind of SPACE_KINDS) {
      try {
        const original = next[kind]
        const binding = config.spaces[kind]
        const localWrap = localOnlyUserWrap(original, binding, session.identity.userId)
        const state = localWrap ? { ...original, envelope: { ...original.envelope,
          wrappedKeys: original.envelope.wrappedKeys.filter(wrap => wrap !== localWrap) } } : original
        const saveLocal = async (replacement: SpaceSession) => {
          const local = withLocalUserWrap(replacement, localWrap)
          await checkpointSpace(checkpoint, next, original, local)
          next[kind] = local
        }
        const spaceId = session.identity.spaceIds[kind]
        const head = await transport.headState(spaceId, config.deviceToken)
        let remoteRevision = head.revision
        const localChanged = binding.baseEnvelope
          ? !sameEncryptedEnvelope(state.envelope, binding.baseEnvelope)
          : state.envelope.payloadHash !== binding.payloadHash

        const own = kind === 'shared' ? state.envelope.wrappedKeys.find(wrap =>
          wrap.recipientType === 'user' && wrap.recipientId === session.identity.userId) : undefined
        const seen = { baseUrl: config.baseUrl, spaceId, baseMac: binding.baseEnvelope?.syncRevision?.mac }
        if (remoteRevision === binding.remoteRevision && !localChanged && (!own || own.recipientProof) &&
            isVerifiedRemote({ ...seen, ...head, envelopeHash: head.envelopeHash })) continue
        if (remoteRevision > binding.remoteRevision || (remoteRevision === binding.remoteRevision &&
            (binding.baseEnvelope?.formatVersion === 2 || (own && !own.recipientProof)))) {
          const received = checkedPull(await transport.pull(spaceId, config.deviceToken), spaceId, remoteRevision)
          remoteRevision = received.revision
          let remoteEnvelope = received.envelope
          await assertAuthenticatedSyncRevision(state, remoteEnvelope, received.revision, binding)
          assertMatchingSyncKdf(state.envelope.kdf, remoteEnvelope.kdf)
          if (kind === 'shared') await assertOwnSharedWrap(next, state.envelope, remoteEnvelope)
          if (own && !own.recipientProof && !ownUserWrappedKey(remoteEnvelope, own.recipientId).recipientProof) {
            const stamped = await withRecipientProof(next.personal.dek, recipientProofContext(next, remoteEnvelope), own)
            const candidate = { ...remoteEnvelope, wrappedKeys: remoteEnvelope.wrappedKeys.map(wrap =>
              wrap.recipientType === 'user' && wrap.recipientId === own.recipientId ? stamped : wrap) }
            const outgoing = candidate.formatVersion === 2 ? await withSyncRevision(state.dek, candidate, remoteRevision + 1) : candidate
            await transport.addRecipientProof(spaceId, config.deviceToken, remoteRevision, stamped.recipientProof!, outgoing.syncRevision)
            remoteRevision += 1
            remoteEnvelope = await verifyCommittedEnvelope(transport, state.dek, spaceId, config.deviceToken, remoteRevision, outgoing)
          }
          const remote = { ...received, revision: remoteRevision, envelope: remoteEnvelope }
          if (remoteRevision === binding.remoteRevision) {
            if (!localChanged) {
              if (received.revision === remoteRevision) {
                rememberVerifiedRemote({ ...seen, revision: remoteRevision, envelopeHash: received.envelopeHash })
              }
              continue
            }
            const outgoing = await envelopeForSyncWrite(state, state.envelope, remoteRevision)
            const { revision, committed } = await pushVerifiedEnvelope(transport, state.dek, config.deviceToken, remoteRevision, outgoing)
            const savedState = { ...state, envelope: committed, revision: state.revision + 1 }
            config.spaces[kind] = { remoteRevision: revision, payloadHash: committed.payloadHash, baseEnvelope: committed }
            await saveLocal(savedState)
            sessionChanged = true
            continue
          }
          await assertAuthenticNewerWraps(state.envelope.wrappedKeys, remoteEnvelope.wrappedKeys, state.dek, spaceTagContext(state.envelope))
          const mergedWrappedKeys = mergeWrappedKeysForSync(remoteEnvelope.wrappedKeys, state.envelope.wrappedKeys)
          const preservesNewerWrapping = mergedWrappedKeys.length !== remoteEnvelope.wrappedKeys.length ||
            mergedWrappedKeys.some((wrapped, index) => !remoteEnvelope.wrappedKeys[index] ||
              !sameWrappedKey(wrapped, remoteEnvelope.wrappedKeys[index]!))
          if (localChanged || preservesNewerWrapping) {
            if (!sameEncryptedEnvelope(remoteEnvelope, state.envelope) &&
                state.envelope.payloadHash === remoteEnvelope.payloadHash) {
              const protectedEnvelope = await envelopeForSyncWrite(
                state, mergeEnvelopeWrappingForSync(remoteEnvelope, state.envelope), remote.revision,
              )
              const { revision, committed } = await pushVerifiedEnvelope(
                transport, state.dek, config.deviceToken, remote.revision, protectedEnvelope)
              const protectedState: SpaceSession = { ...state, envelope: protectedEnvelope, revision: state.revision + 1 }
              config.spaces[kind] = { remoteRevision: revision, payloadHash: protectedEnvelope.payloadHash,
                baseEnvelope: committed }
              await saveLocal(protectedState)
              sessionChanged = true
              continue
            }
            if (!sameEncryptedEnvelope(remote.envelope, state.envelope)) {
              if (!binding.baseEnvelope || !isVaultEnvelope(binding.baseEnvelope, spaceId)) {
                const [localDocument, remoteDocument] = await Promise.all([
                  decryptVaultEnvelope(state.envelope, state.dek),
                  decryptVaultEnvelope(remote.envelope, state.dek),
                ])
                const pendingConflict: PendingVaultSyncConflict = {
                  mode: 'space', space: kind, local: localDocument, remote: remoteDocument,
                  localPayloadHash: state.envelope.payloadHash, remotePayloadHash: remote.payloadHash,
                  remoteRevision: remote.revision, remoteEnvelope: remote.envelope,
                }
                return { session: sessionChanged ? next : session, entries: pulledEntries, state: 'conflict',
                  label: t('安全な統合に必要な基準版がないため、残す領域を選んでください。'), pendingConflict,
                  conflicts: [{ space: kind, entryId: '*', fullPath: kind === 'shared' ? t('共有') : t('個人'),
                    reason: 'concurrent-update', changedFields: ['baseSnapshot'] }] }
              }
              const [baseDocument, localDocument, remoteDocument] = await Promise.all([
                decryptVaultEnvelope(binding.baseEnvelope, state.dek),
                decryptVaultEnvelope(state.envelope, state.dek),
                decryptVaultEnvelope(remote.envelope, state.dek),
              ])
              const merged = mergeVaultDocuments(baseDocument, localDocument, remoteDocument)
              if (merged.hasConflicts) {
                const pendingConflict: PendingVaultSyncConflict = {
                  mode: 'entries', space: kind, base: baseDocument, local: localDocument, remote: remoteDocument,
                  provisional: merged.document, conflicts: merged.conflicts,
                  localPayloadHash: state.envelope.payloadHash, remotePayloadHash: remote.payloadHash,
                  remoteRevision: remote.revision, remoteEnvelope: remote.envelope,
                }
                return { session: sessionChanged ? next : session, entries: pulledEntries, state: 'conflict',
                  label: t('同期の競合を選択して解決してください'), pendingConflict,
                  conflicts: describeConflicts(kind, merged.conflicts, [localDocument, remoteDocument, baseDocument]) }
              }
              const mergedEnvelope = await envelopeForSyncWrite(state, await encryptVaultDocument(
                merged.document, state.dek, mergedWrappedKeys, remoteEnvelope.kdf, remoteEnvelope.formatVersion,
              ), remote.revision)
              const { revision, committed } = await pushVerifiedEnvelope(
                transport, state.dek, config.deviceToken, remote.revision, mergedEnvelope)
              const mergedState: SpaceSession = { ...state, envelope: mergedEnvelope, revision: state.revision + 1 }
              config.spaces[kind] = { remoteRevision: revision, payloadHash: mergedEnvelope.payloadHash,
                baseEnvelope: committed }
              await saveLocal(mergedState)
              sessionChanged = true
              pulledEntries = [...(pulledEntries ?? []), ...viewEntriesFromDocument(merged.document, kind)]
              continue
            }
            config.spaces[kind] = { remoteRevision: remote.revision, payloadHash: remote.payloadHash,
              baseEnvelope: remote.envelope }
            await saveLocal(state)
            continue
          }
          const pulled = await decodePulledSpace(kind, state, spaceId, remote)
          config.spaces[kind] = pulled.binding
          await saveLocal(pulled.state)
          sessionChanged = true
          pulledEntries = [...(pulledEntries ?? []), ...pulled.entries]
        } else if (remoteRevision === binding.remoteRevision && localChanged) {
          const outgoing = await envelopeForSyncWrite(state, state.envelope, remoteRevision)
          const { revision, committed } = await pushVerifiedEnvelope(transport, state.dek, config.deviceToken, remoteRevision, outgoing)
          const savedState = { ...state, envelope: committed, revision: state.revision + 1 }
          config.spaces[kind] = { remoteRevision: revision, payloadHash: committed.payloadHash, baseEnvelope: committed }
          await saveLocal(savedState)
          sessionChanged = true
        } else if (remoteRevision === binding.remoteRevision && !localChanged && !binding.baseEnvelope) {
          // v1 configs created before encrypted base snapshots are migrated without persisting plaintext.
          config.spaces[kind] = { ...binding, baseEnvelope: state.envelope }
          await saveLocal(state)
        } else if (remoteRevision < binding.remoteRevision) {
          throw new ServerRolledBack()
        }
      } catch (error) {
        if (kind !== 'shared' || !(error instanceof SyncHttpError) || error.code !== 'SHARED_KEY_ROTATION_PENDING') throw error
        sharedRotationPending = error
      }
    }
    await clearPendingUnlockKeyChange(checkpoint)
    if (!sharedRotationPending) await replaceBootstrapCredential(checkpoint, next, transport)
    const bootstrapCredentialReplaced = !sharedRotationPending && config.bootstrapCredentialNotice
    if (bootstrapCredentialReplaced) {
      delete config.bootstrapCredentialNotice
      await checkpointSpace(checkpoint, next, next.personal)
    }
    const sizeWarning = await vaultSizeWarning(next, config.baseUrl, false)
    return { session: sessionChanged ? next : session, entries: pulledEntries, state: 'synced',
      ...(sizeWarning ? { sizeWarning } : {}),
      label: rewrappedAboveOtherDevice ? t(REWRAPPED_AFTER_OTHER_DEVICE_LABEL) : t('同期済み'),
      ...(bootstrapCredentialReplaced ? { bootstrapCredentialReplaced } : {}),
      ...(sharedRotationPending ? classifyVaultSyncError(sharedRotationPending, navigator.onLine) : {}) }
  } catch (error) {
    return {
      session: sessionChanged ? next : session,
      entries: pulledEntries,
      ...classifyVaultSyncError(error, navigator.onLine),
      ...await sizeWarningAfterError(error, next, config.baseUrl),
    }
  }
}

/**
 * Resolves an in-memory conflict. Decrypted base/local/remote documents are never persisted.
 * The server revision and ciphertext hash are re-read immediately before the CAS PUT.
 */
export async function resolveVaultSyncConflict(
  session: VaultSession,
  pending: PendingVaultSyncConflict,
  choices: Record<string, VaultSyncConflictChoice>,
): Promise<VaultSyncResult> {
  let checkpoint: SyncCheckpoint | undefined
  try { checkpoint = await readSyncCheckpoint(session) } catch { return unreadableSyncSettings(session) }
  if (!checkpoint) return { session, state: 'unconfigured', label: t('同期未設定') }
  const { config } = checkpoint
  const kind = pending.space
  const state = session[kind]
  const spaceId = session.identity.spaceIds[kind]
  if (state.envelope.payloadHash !== pending.localPayloadHash) {
    return { session, state: 'conflict', label: t('ローカル側が再変更されたため、競合を取り直してください。') }
  }
  const resolved = applyConflictChoices(pending, choices)
  const transport = new HttpEncryptedSyncTransport(config.baseUrl)
  try {
    await assertSessionIsStored(session)
    const headRevision = await transport.head(spaceId, config.deviceToken)
    if (headRevision !== pending.remoteRevision) {
      return { session, state: 'conflict', label: t('相手側が再変更されたため、競合を取り直してください。') }
    }
    const remote = await transport.pull(spaceId, config.deviceToken)
    if (remote.revision !== pending.remoteRevision || remote.payloadHash !== pending.remotePayloadHash ||
        !isVaultEnvelope(remote.envelope, spaceId) || !sameEncryptedEnvelope(remote.envelope, pending.remoteEnvelope)) {
      return { session, state: 'conflict', label: t('相手側の暗号文が変わったため、競合を取り直してください。') }
    }
    await assertAuthenticatedSyncRevision(state, remote.envelope, remote.revision, config.spaces[kind])
    if (kind === 'shared') {
      const localWrap = localOnlyUserWrap(state, config.spaces[kind], session.identity.userId)
      await assertOwnSharedWrap(session, { ...state.envelope, wrappedKeys: state.envelope.wrappedKeys.filter(wrap => wrap !== localWrap) }, remote.envelope)
    }
    assertMatchingSyncKdf(state.envelope.kdf, remote.envelope.kdf)
    await assertAuthenticNewerWraps(state.envelope.wrappedKeys, remote.envelope.wrappedKeys, state.dek, spaceTagContext(state.envelope))
    const localWrap = localOnlyUserWrap(state, config.spaces[kind], session.identity.userId)
    const sharedWrapping = localWrap ? { ...state.envelope, wrappedKeys: state.envelope.wrappedKeys.filter(wrap => wrap !== localWrap) } : state.envelope
    const wrappedKeys = mergeEnvelopeWrappingForSync(remote.envelope, sharedWrapping).wrappedKeys
    const envelope = await envelopeForSyncWrite(state, await encryptVaultDocument(
      resolved, state.dek, wrappedKeys, remote.envelope.kdf, remote.envelope.formatVersion,
    ), remote.revision)
    const { revision, committed } = await pushVerifiedEnvelope(transport, state.dek, config.deviceToken, remote.revision, envelope)
    const resolvedState = withLocalUserWrap({ ...state, envelope, revision: state.revision + 1 }, localWrap)
    const next: VaultSession = { ...session, [kind]: resolvedState }
    config.spaces[kind] = { remoteRevision: revision, payloadHash: envelope.payloadHash, baseEnvelope: committed }
    await checkpointSpace(checkpoint, next, state, resolvedState)
    const sizeWarning = await vaultSizeWarning(next, config.baseUrl, false)
    return { session: next, entries: viewEntriesFromDocument(resolved, kind), state: 'synced', label: t('競合を解決して同期しました'),
      ...(sizeWarning ? { sizeWarning } : {}) }
  } catch (error) {
    return { session, ...classifyVaultSyncError(error, navigator.onLine), ...await sizeWarningAfterError(error, session, config.baseUrl) }
  }
}

interface RestoredSpace {
  document: VaultDocument
  /** Present when a person has to choose between the two sides. */
  pending: Extract<PendingVaultSyncConflict, { mode: 'entries' }>
  local: SpaceSession
  remote: { revision: number; envelope: VaultEnvelope }
}

/** What accepting a restored server would do. Nothing is stored until it is committed. */
export interface RestoredServerAcceptance {
  spaces: SpaceKind[]
  conflicts: VaultSyncConflictDescriptor[]
}

/** What to keep for every item both sides changed, by space and item. */
export type RestoredServerChoices = Partial<Record<SpaceKind, Record<string, VaultSyncConflictChoice>>>

// Only an acceptance prepared here, after the unlock credentials were checked, can be committed.
const preparedAcceptances = new WeakMap<RestoredServerAcceptance, {
  expectedConfig: EncryptedSyncConfig
  spaces: Partial<Record<SpaceKind, RestoredSpace>>
}>()

function assertOwnerSession(session: VaultSession): void {
  if (session.identity.role !== 'owner' || session.identity.userId !== session.identity.ownerUserId) {
    throw new Error(t('控えから戻したサーバーを受け入れられるのは管理者だけです。'))
  }
}

/** Reads one space and tells whether the server went back behind the state this device last synchronized with. */
async function readRestoredSpace(
  session: VaultSession, kind: SpaceKind, config: VaultSyncConfig, transport: HttpEncryptedSyncTransport,
): Promise<{ revision: number; envelope: VaultEnvelope; rolledBack: boolean }> {
  const state = session[kind], binding = config.spaces[kind]
  const spaceId = session.identity.spaceIds[kind]
  const { revision, envelope } = checkedPull(await transport.pull(spaceId, config.deviceToken), spaceId, 1)
  const rolledBack = envelope.vaultId === state.envelope.vaultId && await isRolledBack(state, envelope, revision, binding)
  if (!rolledBack) await assertAuthenticatedSyncRevision(state, envelope, revision, binding)
  if (envelope.vaultId !== state.envelope.vaultId) throw new Error(t('同期サーバーのリビジョンを確認できませんでした。'))
  assertMatchingSyncKdf(state.envelope.kdf, envelope.kdf)
  return { revision, envelope, rolledBack }
}

/**
 * The server takes a normal save only with its own key wraps, so everyone else's wrap stays as the server
 * has it. This person's wrap is the newer one: an unlock key changed after the backup must not come back.
 */
async function wrapsForRestoredSpace(session: VaultSession, kind: SpaceKind, remote: VaultEnvelope): Promise<{ wraps: WrappedSpaceKey[]; behind: number }> {
  const { envelope: local, dek } = session[kind]
  const { userId } = session.identity
  const localWrap = ownUserWrappedKey(local, userId), remoteWrap = ownUserWrappedKey(remote, userId)
  const behind = wrappedGeneration(localWrap) - wrappedGeneration(remoteWrap)
  if (kind === 'shared') await assertOwnSharedWrap(session, behind > 0
    ? { ...local, wrappedKeys: local.wrappedKeys.filter((wrap) => wrap !== localWrap) } : local, remote)
  await assertAuthenticNewerWraps([localWrap], [remoteWrap], dek, spaceTagContext(local))
  if (behind === 0 && !sameWrapWithoutRecipientProof(localWrap, remoteWrap)) {
    throw new Error(t('同じ世代に異なる鍵の包みがあります。同期を止めました。'))
  }
  return { behind, wraps: remote.wrappedKeys.map((wrap) => wrap === remoteWrap && behind > 0 ? localWrap : wrap) }
}

/**
 * Checks who is asking and what the server holds, and works out the merge. Returns false when the
 * passphrase or the key file is wrong. Writes nothing.
 */
export async function prepareRestoredServerAcceptance(
  session: VaultSession, passphrase: string, keyFile: unknown,
): Promise<RestoredServerAcceptance | false> {
  assertOwnerSession(session)
  const checkpoint = await readSyncCheckpoint(session)
  if (!checkpoint) throw new Error(t('先に同期サーバーを設定してください。'))
  await assertSessionIsStored(session)
  if (!await verifyRepromptPassphrase(passphrase, keyFile, session.personal.envelope, session.identity.userId)) return false

  const { config, metadata } = checkpoint
  const transport = new HttpEncryptedSyncTransport(config.baseUrl)
  const behind: number[] = []
  const acceptance: RestoredServerAcceptance = { spaces: [], conflicts: [] }
  const spaces: Partial<Record<SpaceKind, RestoredSpace>> = {}
  for (const kind of SPACE_KINDS) {
    const { rolledBack, ...remote } = await readRestoredSpace(session, kind, config, transport)
    const keys = await wrapsForRestoredSpace(session, kind, remote.envelope)
    behind.push(keys.behind)
    if (!rolledBack) continue
    const local = session[kind]
    const base = config.spaces[kind].baseEnvelope
    const [localDocument, remoteDocument, previous] = await Promise.all([
      decryptVaultEnvelope(local.envelope, local.dek),
      decryptVaultEnvelope(remote.envelope, local.dek),
      decryptVaultEnvelope(base && isVaultEnvelope(base, remote.envelope.spaceId) ? base : local.envelope, local.dek),
    ])
    const merged = mergeRestoredServerDocuments(previous, localDocument, remoteDocument)
    spaces[kind] = { document: merged.document, local, remote, pending: {
      mode: 'entries', space: kind, base: previous, local: localDocument, remote: remoteDocument,
      provisional: merged.document, conflicts: merged.conflicts,
      localPayloadHash: local.envelope.payloadHash, remotePayloadHash: remote.envelope.payloadHash,
      remoteRevision: remote.revision, remoteEnvelope: remote.envelope,
    } }
    acceptance.spaces.push(kind)
    acceptance.conflicts.push(...describeConflicts(kind, merged.conflicts, [localDocument, remoteDocument]))
  }
  if (!acceptance.spaces.length) throw new Error(t('同期サーバーは前より古くなっていません。もう一度同期してください。'))
  if (metadata.wrappedManagementKey) {
    const remoteManagement = await transport.pullManagementWrap(config.deviceToken)
    assertManagementWrappedKey(remoteManagement, metadata.userId)
    behind.push(wrappedGeneration(metadata.wrappedManagementKey) - wrappedGeneration(remoteManagement))
  }
  // The wraps of all spaces are replaced together and one generation at a time.
  if (behind.some((difference) => difference > 1) || (behind.includes(1) && behind.some((difference) => difference !== 1))) {
    throw new Error(t('控えの後に解錠の鍵を 2 回以上変えているため、このサーバーは受け入れられません。もっと新しい控えから戻してください。'))
  }
  preparedAcceptances.set(acceptance, { expectedConfig: metadata.encryptedSyncConfig, spaces })
  return acceptance
}

/**
 * Makes what the server holds now the state this device synchronizes from, with the merge as its local
 * content. The next normal synchronization sends what the server is missing.
 */
export async function commitRestoredServerAcceptance(
  session: VaultSession,
  acceptance: RestoredServerAcceptance,
  choices: RestoredServerChoices,
): Promise<VaultSyncResult & { entries: VaultEntry[] }> {
  assertOwnerSession(session)
  const prepared = preparedAcceptances.get(acceptance)
  const checkpoint = await readSyncCheckpoint(session)
  const changed = () => new LocalVaultWriteConflict(t('確かめている間に金庫かサーバーの中身が変わりました。何も変えていません。もう一度やり直してください。'))
  if (!prepared || !checkpoint) throw changed()
  const { config, metadata } = checkpoint
  await assertSessionIsStored(session)
  const transport = new HttpEncryptedSyncTransport(config.baseUrl)
  const next: VaultSession = { ...session }
  const entries: VaultEntry[] = []
  const savedAt = new Date().toISOString()
  for (const kind of acceptance.spaces) {
    const { document, pending, local, remote } = prepared.spaces[kind]!
    const state = session[kind]
    if (state.revision !== local.revision || !sameEncryptedEnvelope(state.envelope, local.envelope)) throw changed()
    const current = await readRestoredSpace(session, kind, config, transport)
    if (!current.rolledBack || current.revision !== remote.revision ||
        current.envelope.syncRevision?.mac !== remote.envelope.syncRevision?.mac ||
        !sameEncryptedEnvelope(current.envelope, remote.envelope)) throw changed()
    const resolved = pending.conflicts.length ? applyConflictChoices(pending, choices[kind] ?? {}) : document
    const { wraps } = await wrapsForRestoredSpace(session, kind, remote.envelope)
    next[kind] = { ...state, revision: state.revision + 1, envelope: await encryptVaultDocument(
      resolved, state.dek, wraps, remote.envelope.kdf, remote.envelope.formatVersion) }
    config.spaces[kind] = { remoteRevision: remote.revision, payloadHash: remote.envelope.payloadHash, baseEnvelope: remote.envelope }
    entries.push(...viewEntriesFromDocument(resolved, kind))
  }
  // One transaction, and only if this device still holds exactly what was compared.
  await commitEntryEnvelopes(SPACE_KINDS.map((kind) => {
    const { envelope, revision } = session[kind]
    return { expected: { spaceId: envelope.spaceId, revision, envelope }, ...(next[kind] === session[kind] ? {} : {
      replacement: { spaceId: envelope.spaceId, revision: next[kind].revision, envelope: next[kind].envelope, savedAt } }) }
  }), {
    metadata: { ...metadata, encryptedSyncConfig: await encryptConfig(config, session.personal.dek), savedAt },
    expectedConfig: prepared.expectedConfig,
  })
  preparedAcceptances.delete(acceptance)
  return { session: next, entries, replacedSpaces: acceptance.spaces, state: 'synced', label: t('サーバーの今の中身を受け入れました') }
}
