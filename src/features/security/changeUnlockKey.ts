import {
  constantTimeEqual,
  decryptVaultEnvelope,
  DEFAULT_KDF_ITERATIONS,
  DEFAULT_KDF_MEMORY_KIB,
  canonicalPassphrase,
  deriveUserKek,
  deriveUserKekForWrap,
  encryptVaultDocument,
  generateSpaceDek,
  managementRewrapContext,
  readKeyFileSecret,
  unwrapOrganizationManagementKey,
  unwrapSpaceKey,
  userKdfForEnvelope,
  wrapOrganizationManagementKey,
  withRecipientProof,
  withRewrapTag,
  wrapSpaceKey,
  type KdfParameters,
  type VaultEnvelope,
  type WrappedSpaceKey,
} from '../../core'
import { WINDOWS_HELLO_STORAGE_PREFIX } from './windowsHello'
import { finishDeviceSigningKeyRewrap, stageDeviceSigningKeyRewrap } from '../../core/deviceSigningKey'
import { deriveUseOnlyTrustKey } from '../../core/useOnlyTrustRegistry'
import { indexedDbDeviceLocalStore, withDeviceSigningKeyWrite } from '../../storage/deviceLocalStore'
import {
  discardUnlockKeyChangeStage,
  indexedDbEncryptedVaultStore,
  LocalVaultWriteConflict,
  promoteUnlockKeyChange,
  readUnlockKeyChangeStage,
  stageUnlockKeyChange,
  type StoredCipherEnvelope,
  type StoredVaultMetadata,
  type UnlockKeyChangeStage,
} from '../../storage/encryptedVaultStore'
import type { SpaceSession, VaultIdentity, VaultSession } from '../../storage/vaultPersistence'
import { submitUnlockKeyChange, synchronizeBeforeUnlockKeyChange } from '../../sync/vaultSync'

import { EMERGENCY_ACCESS_STORAGE_PREFIX } from './emergencyAccessCode'
import { SECURITY_KEY_STORAGE_PREFIX } from './securityKeyUnlock'
import { MY_NUMBER_CARD_STORAGE_PREFIX } from './myNumberCardUnlock'
import { t } from '../../i18n/translate.ts'

// Device unlock records wrap the old user KEK; a key change clears them all (Windows Hello, the emergency access code, security keys).
const DEVICE_UNLOCK_PREFIXES = [WINDOWS_HELLO_STORAGE_PREFIX, EMERGENCY_ACCESS_STORAGE_PREFIX, SECURITY_KEY_STORAGE_PREFIX, MY_NUMBER_CARD_STORAGE_PREFIX] as const
const SPACE_KINDS = ['shared', 'personal'] as const
const MAX_PASSPHRASE_LENGTH = 1024

export interface ChangeUnlockKeyInput {
  currentPassphrase: string
  currentKeyFile: unknown
  newPassphrase: string
  newKeyFile: unknown
  signal?: AbortSignal
}

export interface ChangeUnlockKeyResult {
  session: VaultSession
  invalidatedDeviceUnlocks: number
  deviceUnlockInvalidationFailures?: number
}

function userWrapper(envelope: VaultEnvelope, userId: string): WrappedSpaceKey {
  const wrapped = envelope.wrappedKeys.find((key) => key.recipientType === 'user' && key.recipientId === userId)
  if (!wrapped) throw new Error(t('この利用者の鍵が見つかりません。'))
  return wrapped
}

function identityFromMetadata(metadata: StoredVaultMetadata): VaultIdentity {
  return {
    organizationId: metadata.organizationId,
    userId: metadata.userId,
    ownerUserId: metadata.ownerUserId,
    role: metadata.role,
    spaceIds: { ...metadata.spaceIds },
  }
}

async function readActiveRecords(metadata: StoredVaultMetadata): Promise<StoredCipherEnvelope[]> {
  const records = await Promise.all(SPACE_KINDS.map((kind) => indexedDbEncryptedVaultStore.get(metadata.spaceIds[kind])))
  if (records.some((record) => !record)) throw new Error(t('金庫が見つかりません。'))
  return records as StoredCipherEnvelope[]
}

async function authenticateCurrentKey(
  input: ChangeUnlockKeyInput,
  metadata: StoredVaultMetadata,
  records: StoredCipherEnvelope[],
): Promise<{ currentKdf: KdfParameters; deks: Uint8Array[]; managementKey?: Uint8Array }> {
  const secret = await readKeyFileSecret(input.currentKeyFile)
  const currentKdf = userKdfForEnvelope(records[0]!.envelope, metadata.userId)
  const userKek = await deriveUserKekForWrap(input.currentPassphrase, secret, currentKdf,
    userWrapper(records[0]!.envelope, metadata.userId), records[0]!.envelope.vaultId)
  const deks: Uint8Array[] = []
  try {
    for (const record of records) {
      const dek = await unwrapSpaceKey(userWrapper(record.envelope, metadata.userId), userKek, record.envelope.vaultId)
      deks.push(dek)
      await decryptVaultEnvelope(record.envelope, dek)
    }
    const managementKey = metadata.wrappedManagementKey
      ? await unwrapOrganizationManagementKey(metadata.wrappedManagementKey, userKek, metadata.organizationId)
      : undefined
    return { currentKdf, deks, ...(managementKey ? { managementKey } : {}) }
  } catch (error) {
    for (const dek of deks) dek.fill(0)
    throw error
  } finally {
    secret.fill(0)
    userKek.fill(0)
  }
}

async function createUserWrap(
  envelope: VaultEnvelope,
  userId: string,
  dek: Uint8Array,
  userKek: Uint8Array,
  kdf: KdfParameters,
): Promise<WrappedSpaceKey> {
  return withRewrapTag(dek, { vaultId: envelope.vaultId, spaceId: envelope.spaceId }, {
    ...await wrapSpaceKey(dek, userKek, 'user', userId, envelope.vaultId),
    kdf: { ...kdf },
    generation: (userWrapper(envelope, userId).generation ?? 0) + 1,
  })
}

async function rotateOfflineSpaceKey(
  record: StoredCipherEnvelope,
  metadata: StoredVaultMetadata,
  previousDek: Uint8Array,
  nextDek: Uint8Array,
  nextUserKek: Uint8Array,
  managementKey: Uint8Array | undefined,
  kdf: KdfParameters,
  savedAt: string,
): Promise<StoredCipherEnvelope> {
  const { envelope } = record
  const previousUserWrap = userWrapper(envelope, metadata.userId)
  const wrappedKeys: WrappedSpaceKey[] = []
  for (const wrapped of envelope.wrappedKeys) {
    if (wrapped === previousUserWrap) {
      wrappedKeys.push(await createUserWrap(envelope, metadata.userId, nextDek, nextUserKek, kdf))
    } else {
      // Retiring the DEK is safe only if every existing recipient gets a new wrap.
      if (wrapped.recipientType !== 'organization-management' || wrapped.recipientId !== metadata.organizationId ||
          !managementKey) throw new Error(t('この金庫の受取人全員の鍵を更新できません。会社管理鍵と同期の設定を確認してください。'))
      wrappedKeys.push(await withRewrapTag(nextDek, { vaultId: envelope.vaultId, spaceId: envelope.spaceId }, {
        ...await wrapSpaceKey(nextDek, managementKey, wrapped.recipientType, wrapped.recipientId, envelope.vaultId),
        generation: (wrapped.generation ?? 0) + 1,
      }))
    }
  }
  const document = await decryptVaultEnvelope(envelope, previousDek)
  return {
    spaceId: record.spaceId,
    revision: record.revision + 1,
    savedAt,
    envelope: await encryptVaultDocument(document, nextDek, wrappedKeys, kdf, envelope.formatVersion),
  }
}

async function replaceUserWrapper(
  record: StoredCipherEnvelope,
  userId: string,
  dek: Uint8Array,
  userKek: Uint8Array,
  kdf: KdfParameters,
  savedAt: string,
  recipient?: { organizationId: string; personalDek: Uint8Array },
): Promise<StoredCipherEnvelope> {
  const previous = userWrapper(record.envelope, userId)
  const wrapped = await createUserWrap(record.envelope, userId, dek, userKek, kdf)
  const replacement = recipient
    ? await withRecipientProof(recipient.personalDek, {
      organizationId: recipient.organizationId, vaultId: record.envelope.vaultId, spaceId: record.spaceId,
    }, wrapped)
    : wrapped
  return {
    spaceId: record.spaceId,
    revision: record.revision + 1,
    envelope: {
      ...record.envelope,
      wrappedKeys: record.envelope.wrappedKeys.map((wrapped) => wrapped === previous ? replacement : { ...wrapped }),
    },
    savedAt,
  }
}

/** Verifies a staged envelope and clears its unwrapped DEK if authenticated decryption fails. */
export async function validateUnlockKeyChangeRecord(
  record: StoredCipherEnvelope,
  dek: Uint8Array,
): Promise<SpaceSession> {
  try {
    await decryptVaultEnvelope(record.envelope, dek)
    return { dek, envelope: record.envelope, revision: record.revision }
  } catch (error) {
    dek.fill(0)
    throw error
  }
}

async function validateStagedRecords(
  stage: UnlockKeyChangeStage,
  userId: string,
  userKek: Uint8Array,
): Promise<SpaceSession[]> {
  const sessions: SpaceSession[] = []
  try {
    for (const record of stage.replacementRecords) {
      const dek = await unwrapSpaceKey(userWrapper(record.envelope, userId), userKek, record.envelope.vaultId)
      sessions.push(await validateUnlockKeyChangeRecord(record, dek))
    }
    if (stage.replacementMetadata.wrappedManagementKey) {
      const managementKey = await unwrapOrganizationManagementKey(
        stage.replacementMetadata.wrappedManagementKey,
        userKek,
        stage.replacementMetadata.organizationId,
      )
      managementKey.fill(0)
    }
    return sessions
  } catch (error) {
    for (const session of sessions) session.dek.fill(0)
    throw error
  }
}

function invalidateDeviceUnlocks(): { invalidated: number; failures: number } {
  let keys: string[]
  try {
    keys = Array.from({ length: localStorage.length }, (_, index) => localStorage.key(index))
      .filter((key): key is string => Boolean(key && DEVICE_UNLOCK_PREFIXES.some((prefix) => key.startsWith(prefix))))
  } catch {
    return { invalidated: 0, failures: 1 }
  }
  let invalidated = 0
  let failures = 0
  for (const key of keys) {
    try {
      localStorage.removeItem(key)
      if (localStorage.getItem(key) === null) invalidated += 1
      else failures += 1
    } catch { failures += 1 }
  }
  return { invalidated, failures }
}

/** A throwaway session over the stored records; its DEKs are copies so the caller can clear them. */
function sessionOverRecords(metadata: StoredVaultMetadata, records: StoredCipherEnvelope[], deks: Uint8Array[]): VaultSession {
  return {
    identity: identityFromMetadata(metadata),
    shared: { dek: deks[0]!.slice(), envelope: records[0]!.envelope, revision: records[0]!.revision },
    personal: { dek: deks[1]!.slice(), envelope: records[1]!.envelope, revision: records[1]!.revision },
  }
}

function clearSession(session: VaultSession | undefined): void {
  session?.shared.dek.fill(0)
  session?.personal.dek.fill(0)
}

/** The same passphrase is fine while the key file changes: replacing a leaked key file alone must stay possible. */
export async function assertUnlockKeyChanges(input: ChangeUnlockKeyInput): Promise<void> {
  if (canonicalPassphrase(input.newPassphrase) !== canonicalPassphrase(input.currentPassphrase)) return
  const current = await readKeyFileSecret(input.currentKeyFile)
  let next: Uint8Array | undefined
  try {
    next = await readKeyFileSecret(input.newKeyFile)
    if (constantTimeEqual(current, next)) throw new Error(t('今と同じ金庫パスフレーズには変更できません。'))
  } finally {
    current.fill(0)
    next?.fill(0)
  }
}

/** Rotates offline Space keys and rewraps the current user's keys on synchronized vaults. */
export function changeUnlockKey(input: ChangeUnlockKeyInput): Promise<ChangeUnlockKeyResult> {
  return withDeviceSigningKeyWrite(() => changeUnlockKeyUnderLock(input))
}

async function changeUnlockKeyUnderLock(input: ChangeUnlockKeyInput): Promise<ChangeUnlockKeyResult> {
  await assertUnlockKeyChanges(input)
  const newPassphrase = canonicalPassphrase(input.newPassphrase)
  if (newPassphrase.length < 12) throw new Error(t('金庫パスフレーズは12文字以上にしてください。'))
  if (newPassphrase.length > MAX_PASSPHRASE_LENGTH) throw new Error(t('金庫パスフレーズが長すぎます。'))
  input.signal?.throwIfAborted()

  let metadata = await indexedDbEncryptedVaultStore.getMetadata()
  if (!metadata) throw new Error(t('利用者情報が見つかりません。'))
  if (metadata.pendingUnlockKeyChange) throw new Error(t('先に解錠の鍵を同期してください。'))
  let records = await readActiveRecords(metadata)
  const current = await authenticateCurrentKey(input, metadata, records)
  const synchronized = Boolean(metadata.encryptedSyncConfig)
  let syncSession: VaultSession | undefined
  let newSecret: Uint8Array | undefined
  let newUserKek: Uint8Array | undefined
  let offlineTrustKey: Uint8Array | undefined
  const newDeks: Uint8Array[] = []
  let stagedSessions: SpaceSession[] = []
  let stageId: string | undefined
  let stagePromoted = false
  try {
    if (synchronized) {
      // Import first: a change another device already made is verified and adopted here, so this
      // device rewraps one generation above it instead of colliding at the same generation.
      syncSession = sessionOverRecords(metadata, records, current.deks)
      await synchronizeBeforeUnlockKeyChange(syncSession)
      input.signal?.throwIfAborted()
      metadata = await indexedDbEncryptedVaultStore.getMetadata()
      if (!metadata) throw new Error(t('利用者情報が見つかりません。'))
      if (metadata.pendingUnlockKeyChange) throw new Error(t('先に解錠の鍵を同期してください。'))
      records = await readActiveRecords(metadata)
      for (const [index, record] of records.entries()) await decryptVaultEnvelope(record.envelope, current.deks[index]!)
    }
    input.signal?.throwIfAborted()
    newSecret = await readKeyFileSecret(input.newKeyFile)
    // A vault made with a weaker Argon2 cost is raised to today's default; a stronger cost is kept.
    const derived = await deriveUserKek(newPassphrase, newSecret, {
      memoryKiB: Math.max(current.currentKdf.memoryKiB, DEFAULT_KDF_MEMORY_KIB),
      iterations: Math.max(current.currentKdf.iterations, DEFAULT_KDF_ITERATIONS),
      parallelism: current.currentKdf.parallelism,
    })
    newUserKek = derived.key
    const savedAt = new Date().toISOString()
    const replacements: StoredCipherEnvelope[] = []
    for (const [index, record] of records.entries()) {
      if (synchronized) {
        const recipient = index === 0 ? { organizationId: metadata.organizationId, personalDek: current.deks[1]! } : undefined
        replacements.push(await replaceUserWrapper(record, metadata.userId, current.deks[index]!,
          newUserKek, derived.kdf, savedAt, recipient))
      } else {
        const newDek = generateSpaceDek()
        newDeks.push(newDek)
        replacements.push(await rotateOfflineSpaceKey(
          record, metadata, current.deks[index]!, newDek, newUserKek, current.managementKey, derived.kdf, savedAt))
      }
    }
    const personalDek = synchronized ? current.deks[1]! : newDeks[1]!
    if (!synchronized && current.managementKey && metadata.role === 'owner') {
      offlineTrustKey = await deriveUseOnlyTrustKey(metadata.organizationId, current.managementKey)
    }
    let replacementManagementKey = metadata.wrappedManagementKey
    if (metadata.wrappedManagementKey && current.managementKey) {
      // Tagged with the personal Space DEK, which every device of this Owner holds while unlocked.
      replacementManagementKey = await withRewrapTag(personalDek, managementRewrapContext(metadata.organizationId), {
        ...await wrapOrganizationManagementKey(current.managementKey, newUserKek, metadata.userId, metadata.organizationId),
        kdf: { ...derived.kdf },
        generation: (metadata.wrappedManagementKey.generation ?? 0) + 1,
      })
    }
    stageId = crypto.randomUUID()
    await stageUnlockKeyChange({
      id: stageId,
      expectedRecords: records,
      replacementRecords: replacements,
      expectedMetadata: metadata,
      replacementMetadata: {
        ...metadata,
        ...(replacementManagementKey ? { wrappedManagementKey: replacementManagementKey } : {}),
        ...(synchronized ? { pendingUnlockKeyChange: true } : {}),
        savedAt,
      },
      createdAt: savedAt,
    })
    input.signal?.throwIfAborted()
    const staged = await readUnlockKeyChangeStage(stageId)
    if (!staged) throw new Error(t('新しい解錠鍵の一時保存を読み戻せませんでした。'))
    stagedSessions = await validateStagedRecords(staged, metadata.userId, newUserKek)
    input.signal?.throwIfAborted()
    if (synchronized && syncSession) {
      // The server must accept the change before this device commits it.
      const ownWrap = (record: StoredCipherEnvelope) => userWrapper(record.envelope, metadata!.userId)
      await submitUnlockKeyChange(syncSession, {
        shared: ownWrap(replacements[0]!), personal: ownWrap(replacements[1]!),
        ...(replacementManagementKey && metadata.wrappedManagementKey ? { management: replacementManagementKey } : {}),
      }, {
        shared: ownWrap(records[0]!).generation ?? 0, personal: ownWrap(records[1]!).generation ?? 0,
        ...(metadata.wrappedManagementKey ? { management: metadata.wrappedManagementKey.generation ?? 0 } : {}),
      })
    }
    if (!synchronized) {
      await stageDeviceSigningKeyRewrap(indexedDbDeviceLocalStore, current.deks[1]!, stagedSessions[1]!.dek)
      await promoteUnlockKeyChange(stageId, input.signal)
    } else {
      // The server already holds the new wraps, so the local commit must not be abandoned: a sync that
      // wrote these records in the meantime only means the same wraps are restaged over the newer records.
      for (let attempt = 0; ; attempt += 1) {
        try { await promoteUnlockKeyChange(stageId); break } catch (error) {
          if (!(error instanceof LocalVaultWriteConflict) || attempt >= 4) {
            throw new Error(t('同期サーバーでは新しい解錠の鍵に切り替わりましたが、この端末に保存できませんでした。この端末は今までの鍵で開き、次に同期すると新しい鍵に替わります。'))
          }
        }
        const freshMetadata = await indexedDbEncryptedVaultStore.getMetadata()
        if (!freshMetadata) throw new Error(t('利用者情報が見つかりません。'))
        const freshRecords = await readActiveRecords(freshMetadata)
        const replacementOwn = replacements.map((record) => userWrapper(record.envelope, freshMetadata.userId))
        const restaged: UnlockKeyChangeStage = {
          ...staged,
          expectedRecords: freshRecords,
          replacementRecords: freshRecords.map((record, index) => ({
            ...record, revision: record.revision + 1, savedAt,
            envelope: { ...record.envelope, wrappedKeys: record.envelope.wrappedKeys.map((wrapped) =>
              wrapped.recipientType === 'user' && wrapped.recipientId === freshMetadata.userId ? replacementOwn[index]! : { ...wrapped }) },
          })),
          expectedMetadata: freshMetadata,
          replacementMetadata: { ...freshMetadata, ...(replacementManagementKey ? { wrappedManagementKey: replacementManagementKey } : {}),
            pendingUnlockKeyChange: true, savedAt },
        }
        await stageUnlockKeyChange(restaged)
        for (const [index, record] of restaged.replacementRecords.entries()) {
          stagedSessions[index] = { ...stagedSessions[index]!, envelope: record.envelope, revision: record.revision }
        }
        staged.replacementMetadata = restaged.replacementMetadata
      }
    }
    stagePromoted = true
    if (!synchronized) {
      // The next unlock can retry cleanup if the process stops after the commit.
      await finishDeviceSigningKeyRewrap(indexedDbDeviceLocalStore, stagedSessions[1]!.dek).catch(() => undefined)
    }

    // The staged records were read back and decrypted before the atomic promotion.
    // Cleanup after this boundary must not report the committed key change as failed.
    const invalidation = invalidateDeviceUnlocks()
    const session: VaultSession = {
      identity: identityFromMetadata(staged.replacementMetadata),
      shared: stagedSessions[0]!,
      personal: stagedSessions[1]!,
      ...(offlineTrustKey ? { useOnlyTrustKey: offlineTrustKey } : {}),
    }
    offlineTrustKey = undefined
    stagedSessions = []
    return {
      session,
      invalidatedDeviceUnlocks: invalidation.invalidated,
      ...(invalidation.failures > 0 ? { deviceUnlockInvalidationFailures: invalidation.failures } : {}),
    }
  } finally {
    for (const dek of current.deks) dek.fill(0)
    current.managementKey?.fill(0)
    clearSession(syncSession)
    newSecret?.fill(0)
    newUserKek?.fill(0)
    offlineTrustKey?.fill(0)
    for (const dek of newDeks) dek.fill(0)
    for (const session of stagedSessions) session.dek.fill(0)
    if (stageId && !stagePromoted) await discardUnlockKeyChangeStage(stageId).catch(() => undefined)
  }
}
