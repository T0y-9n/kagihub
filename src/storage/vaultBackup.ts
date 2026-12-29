import { constantTimeEqual, fromBase64Url, isSupportedKdfCost, sha256, toBase64Url, utf8, type VaultEnvelope, type WrappedSpaceKey } from '../core'
import { indexedDbEncryptedVaultStore, type StoredCipherEnvelope, type StoredVaultMetadata } from './encryptedVaultStore'
import type { VaultSession } from './vaultPersistence'
import { t } from '../i18n/translate.ts'

export interface EncryptedVaultBackupV1 {
  format: 'key-vault-backup'
  version: 1
  createdAt: string
  spaces: StoredCipherEnvelope[]
  metadata: StoredVaultMetadata
  manifestHash: string
}

type BackupPayload = Omit<EncryptedVaultBackupV1, 'manifestHash'>

function isRecord(value: unknown): value is Record<string, unknown> {
  return Boolean(value) && typeof value === 'object' && !Array.isArray(value)
}

function isIsoDate(value: unknown): value is string {
  return typeof value === 'string' && !Number.isNaN(Date.parse(value))
}

function isBase64Url(value: unknown, minimumBytes = 1): value is string {
  if (typeof value !== 'string') return false
  try { return fromBase64Url(value).length >= minimumBytes } catch { return false }
}

function isExactBase64Url(value: unknown, bytes: number): value is string {
  return typeof value === 'string' && isBase64Url(value, bytes) && fromBase64Url(value).length === bytes
}

function isWrappedKey(value: unknown): value is WrappedSpaceKey {
  if (!isRecord(value)) return false
  return (value.recipientType === 'user' || value.recipientType === 'organization-management')
    && typeof value.recipientId === 'string' && value.recipientId.length > 0
    && value.algorithm === 'AES-GCM' && isExactBase64Url(value.iv, 12) && isBase64Url(value.ciphertext, 32)
}

/** Absent on an envelope that has not been sent to the synchronization server since its last save. */
function isSyncRevision(value: unknown): boolean {
  if (value === undefined) return true
  return isRecord(value) && Number.isSafeInteger(value.revision) && (value.revision as number) >= 1 && isExactBase64Url(value.mac, 32)
}

function isEnvelope(value: unknown, expectedSpaceId: string): value is VaultEnvelope {
  if (!isRecord(value) || value.format !== 'key-vault-envelope'
    // The first synchronization rewrites the stored envelopes as version 2; both versions are current.
    || (value.formatVersion !== 1 && value.formatVersion !== 2) || !isSyncRevision(value.syncRevision)
    || typeof value.vaultId !== 'string' || value.vaultId.length === 0 || value.spaceId !== expectedSpaceId
    || !isRecord(value.kdf) || value.kdf.name !== 'argon2id' || !isBase64Url(value.kdf.salt, 16)
    || !isBase64Url(value.kdf.userKekSalt, 16)
    || !isSupportedKdfCost(value.kdf.memoryKiB, value.kdf.iterations, value.kdf.parallelism)
    || !Array.isArray(value.wrappedKeys) || value.wrappedKeys.length < 2 || !value.wrappedKeys.every(isWrappedKey)
    || !isRecord(value.payload) || value.payload.algorithm !== 'AES-GCM' || !isExactBase64Url(value.payload.iv, 12)
    || !isBase64Url(value.payload.ciphertext, 16) || !isExactBase64Url(value.payloadHash, 32)) return false
  return value.wrappedKeys.some((key) => key.recipientType === 'user')
    && value.wrappedKeys.some((key) => key.recipientType === 'organization-management')
}

function canonicalJson(value: unknown): string {
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(',')}]`
  if (isRecord(value)) return `{${Object.keys(value).sort().map((key) => `${JSON.stringify(key)}:${canonicalJson(value[key])}`).join(',')}}`
  return JSON.stringify(value)
}

async function hashPayload(payload: BackupPayload): Promise<string> {
  return toBase64Url(await sha256(utf8(canonicalJson(payload))))
}

function validatePayload(value: unknown): BackupPayload {
  if (!isRecord(value) || value.format !== 'key-vault-backup' || value.version !== 1 || !isIsoDate(value.createdAt)
    || !Array.isArray(value.spaces) || value.spaces.length !== 2 || !isRecord(value.metadata)) {
    throw new Error(t('鍵ハブの暗号化バックアップではありません。'))
  }
  const metadata = value.metadata
  if (metadata.id !== 'organization' || typeof metadata.organizationId !== 'string' || metadata.organizationId.length === 0
    || typeof metadata.userId !== 'string' || metadata.userId.length === 0
    || typeof metadata.ownerUserId !== 'string' || metadata.ownerUserId.length === 0
    || (metadata.role !== 'owner' && metadata.role !== 'manager' && metadata.role !== 'member')
    || !isRecord(metadata.spaceIds) || typeof metadata.spaceIds.shared !== 'string' || !metadata.spaceIds.shared
    || typeof metadata.spaceIds.personal !== 'string' || !metadata.spaceIds.personal
    || metadata.spaceIds.shared === metadata.spaceIds.personal || !isIsoDate(metadata.savedAt)) {
    throw new Error(t('暗号化バックアップの利用者情報が正しくありません。'))
  }
  if (metadata.role === 'owner' && (!isWrappedKey(metadata.wrappedManagementKey)
    || metadata.wrappedManagementKey.recipientType !== 'user'
    || metadata.wrappedManagementKey.recipientId !== metadata.userId)) {
    throw new Error(t('暗号化バックアップの管理鍵情報が正しくありません。'))
  }
  if (metadata.role !== 'owner' && metadata.wrappedManagementKey !== undefined) {
    throw new Error(t('管理者以外のバックアップに会社管理鍵を含めることはできません。'))
  }
  const expected = new Set([metadata.spaceIds.shared, metadata.spaceIds.personal])
  const spaces = value.spaces as unknown[]
  for (const item of spaces) {
    if (!isRecord(item) || typeof item.spaceId !== 'string' || !expected.delete(item.spaceId)
      || typeof item.revision !== 'number' || !Number.isSafeInteger(item.revision) || item.revision < 1
      || !isIsoDate(item.savedAt) || !isEnvelope(item.envelope, item.spaceId)) {
      throw new Error(t('暗号化バックアップの金庫の情報が正しくありません。'))
    }
  }
  if (expected.size !== 0) throw new Error(t('暗号化バックアップに必要な金庫がありません。'))
  if ('encryptedSyncConfig' in metadata && metadata.encryptedSyncConfig !== undefined) throw new Error(t('暗号化バックアップに端末固有の同期設定を含めることはできません。'))
  return { format: 'key-vault-backup', version: 1, createdAt: value.createdAt as string, spaces: spaces as StoredCipherEnvelope[], metadata: metadata as unknown as StoredVaultMetadata }
}

export async function validateEncryptedVaultBackup(value: unknown): Promise<EncryptedVaultBackupV1> {
  const payload = validatePayload(value)
  const manifestHash = isRecord(value) ? value.manifestHash : undefined
  if (!isExactBase64Url(manifestHash, 32)) throw new Error(t('暗号化バックアップの検証値がありません。'))
  const expected = await hashPayload(payload)
  if (!constantTimeEqual(fromBase64Url(manifestHash), fromBase64Url(expected))) throw new Error(t('暗号化バックアップが変更または破損しています。'))
  return { ...payload, manifestHash }
}

export async function createEncryptedVaultBackup(): Promise<EncryptedVaultBackupV1> {
  const metadata = await indexedDbEncryptedVaultStore.getMetadata()
  if (!metadata) throw new Error(t('暗号化金庫の利用者情報が見つかりません。'))
  const [shared, personal] = await Promise.all([
    indexedDbEncryptedVaultStore.get(metadata.spaceIds.shared), indexedDbEncryptedVaultStore.get(metadata.spaceIds.personal),
  ])
  if (!shared || !personal) throw new Error(t('暗号化金庫の一部が見つかりません。'))
  return buildEncryptedVaultBackup(metadata, shared, personal, new Date())
}

/** Assembles the backup from stored cipher records; only ciphertext envelopes and wrapped keys go in. */
export async function buildEncryptedVaultBackup(metadata: StoredVaultMetadata, shared: StoredCipherEnvelope, personal: StoredCipherEnvelope, createdAt: Date): Promise<EncryptedVaultBackupV1> {
  const portableMetadata = { ...metadata }
  // The sync configuration belongs to this device and must not be cloned through a backup.
  delete portableMetadata.encryptedSyncConfig
  const payload: BackupPayload = { format: 'key-vault-backup', version: 1, createdAt: createdAt.toISOString(), spaces: [shared, personal], metadata: portableMetadata }
  // A file that the restore side would refuse must fail now, not on the day it is needed.
  validatePayload(payload)
  return { ...payload, manifestHash: await hashPayload(payload) }
}

/** The exact text written to a `.kvault` file, shared by the manual download and the automatic backup. */
export function serializeEncryptedVaultBackup(value: EncryptedVaultBackupV1): string {
  return JSON.stringify(value, null, 2)
}

/** Vaults made by earlier releases share their organization, user and space ids, so the random vault ids decide too. */
export function isBackupOfVault({ metadata, spaces }: EncryptedVaultBackupV1, session: Pick<VaultSession, 'identity' | 'shared' | 'personal'>): boolean {
  return metadata.organizationId === session.identity.organizationId && metadata.userId === session.identity.userId &&
    (['shared', 'personal'] as const).every((kind) =>
      spaces.find(({ spaceId }) => spaceId === metadata.spaceIds[kind])?.envelope.vaultId === session[kind].envelope.vaultId)
}

export async function restoreEncryptedVaultBackup(value: unknown): Promise<void> {
  const backup = await validateEncryptedVaultBackup(value)
  await indexedDbEncryptedVaultStore.replaceAll(backup.spaces, backup.metadata)
}

export function downloadEncryptedVaultBackup(value: EncryptedVaultBackupV1): void {
  const url = URL.createObjectURL(new Blob([serializeEncryptedVaultBackup(value)], { type: 'application/json' }))
  const anchor = document.createElement('a')
  anchor.href = url
  anchor.download = `kagihub-${value.createdAt.slice(0, 10)}.kvault`
  anchor.click()
  URL.revokeObjectURL(url)
}
