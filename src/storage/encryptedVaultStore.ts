import type { VaultEnvelope, WrappedSpaceKey } from '../core'
import type { UseOnlyTrustCheckpoint } from '../core/useOnlyTrustRegistry'
import { isIdentityUuid } from '../core/identityUuid'
import type { RevocationHead } from '../core/revocationHistory'
import { t } from '../i18n/translate.ts'

/** IndexedDB stores only this record; plaintext documents never cross it. */
export interface StoredCipherEnvelope {
  spaceId: string
  revision: number
  envelope: VaultEnvelope
  savedAt: string
}

export interface StoredVaultMetadata {
  id: 'organization'
  organizationId: string
  userId: string
  ownerUserId: string
  role: 'owner' | 'manager' | 'member'
  spaceIds: {
    shared: string
    personal: string
  }
  /** Present only for the Owner. It is encrypted by the Owner's User KEK. */
  wrappedManagementKey?: WrappedSpaceKey
  encryptedSyncConfig?: {
    iv: string
    ciphertext: string
  }
  /** A local unlock-key rotation that must reach the sync server before another rotation. */
  pendingUnlockKeyChange?: boolean
  savedAt: string
}

export type EncryptedSyncConfig = NonNullable<StoredVaultMetadata['encryptedSyncConfig']>

export interface EncryptedVaultStore {
  get(spaceId: string): Promise<StoredCipherEnvelope | undefined>
  put(record: StoredCipherEnvelope): Promise<void>
  remove(spaceId: string): Promise<void>
  getMetadata(): Promise<StoredVaultMetadata | undefined>
  putMetadata(record: StoredVaultMetadata): Promise<void>
  replaceMetadata(expected: StoredVaultMetadata, replacement: StoredVaultMetadata): Promise<void>
  putWithMetadata(record: StoredCipherEnvelope, metadata: StoredVaultMetadata, expected: Pick<StoredCipherEnvelope, 'revision' | 'envelope'>, expectedConfig: EncryptedSyncConfig,
    /** Records that stay as they are and must still be the stored ones. */
    unchanged?: readonly Pick<StoredCipherEnvelope, 'spaceId' | 'revision' | 'envelope'>[]): Promise<void>
  replaceAll(records: StoredCipherEnvelope[], metadata: StoredVaultMetadata, expected?: VaultBeforeRestore): Promise<void>
}

export interface UnlockKeyChangeStage {
  id: string
  expectedRecords: StoredCipherEnvelope[]
  replacementRecords: StoredCipherEnvelope[]
  expectedMetadata: StoredVaultMetadata
  replacementMetadata: StoredVaultMetadata
  createdAt: string
}

const DATABASE = 'key-vault-encrypted'
const STORE = 'envelopes'
const METADATA_STORE = 'metadata'
const UNLOCK_KEY_STAGE_STORE = 'unlock-key-stages'
const USE_ONLY_TRUST_STORE = 'use-only-trust-checkpoints'
const SAVE_BACKUP_STORE = 'saved-vault-backups'
const SAVED_BACKUP_LIMIT = 3
const VERSION = 7
const LEGACY_SHARED_SPACE_ID = '00000000-0000-4000-8000-000000000101'
const LEGACY_PERSONAL_SPACE_ID = '00000000-0000-4000-8000-000000000102'

function openDatabase(): Promise<IDBDatabase> {
  return new Promise((resolve, reject) => {
    const request = indexedDB.open(DATABASE, VERSION)
    request.onupgradeneeded = (event) => {
      const database = request.result
      if (!database.objectStoreNames.contains(STORE)) database.createObjectStore(STORE, { keyPath: 'spaceId' })
      if (!database.objectStoreNames.contains(METADATA_STORE)) database.createObjectStore(METADATA_STORE, { keyPath: 'id' })
      if (!database.objectStoreNames.contains(UNLOCK_KEY_STAGE_STORE)) database.createObjectStore(UNLOCK_KEY_STAGE_STORE, { keyPath: 'id' })
      if (!database.objectStoreNames.contains(USE_ONLY_TRUST_STORE)) database.createObjectStore(USE_ONLY_TRUST_STORE)
      if (!database.objectStoreNames.contains(SAVE_BACKUP_STORE)) {
        database.createObjectStore(SAVE_BACKUP_STORE, { keyPath: 'sequence', autoIncrement: true })
      } else if (event.oldVersion === 6) {
        trimSavedVaultBackups(request.transaction!.objectStore(SAVE_BACKUP_STORE))
      }
      if (event.oldVersion > 0 && event.oldVersion < 3) {
        const store = request.transaction?.objectStore(METADATA_STORE)
        const existingRequest = store?.get('organization')
        if (store && existingRequest) existingRequest.onsuccess = () => {
          const existing = existingRequest.result as Partial<StoredVaultMetadata> | undefined
          if (existing && (!existing.userId || !existing.role || !existing.spaceIds)) {
            store.put({
              ...existing,
              userId: existing.ownerUserId,
              role: 'owner',
              spaceIds: { shared: LEGACY_SHARED_SPACE_ID, personal: LEGACY_PERSONAL_SPACE_ID },
            })
          }
        }
      }
    }
    request.onsuccess = () => resolve(request.result)
    request.onerror = () => reject(new Error(t('端末内の暗号化金庫を開けませんでした。')))
  })
}

export interface SavedVaultBackup {
  sequence: number
  id: string
  day: string
  createdAt: string
  metadata: StoredVaultMetadata
  shared: StoredCipherEnvelope
  personal: StoredCipherEnvelope
}

let savedBackupListener: (() => void) | undefined

export function watchSavedVaultBackups(listener: () => void): () => void {
  savedBackupListener = listener
  return () => { if (savedBackupListener === listener) savedBackupListener = undefined }
}

function trimSavedVaultBackups(store: IDBObjectStore): void {
  const scan = store.openKeyCursor(null, 'prev')
  let newest = true
  scan.onsuccess = () => {
    const cursor = scan.result
    if (!cursor) return
    if (newest) {
      newest = false
      cursor.advance(SAVED_BACKUP_LIMIT - 1)
      return
    }
    store.delete(IDBKeyRange.upperBound(cursor.primaryKey, true))
  }
}

function enqueueSavedVaultBackup(transaction: IDBTransaction): void {
  const metadataRequest = transaction.objectStore(METADATA_STORE).get('organization')
  metadataRequest.onsuccess = () => {
    const current = metadataRequest.result as StoredVaultMetadata | undefined
    if (!current) return
    const metadata = { ...current }
    delete metadata.encryptedSyncConfig
    const now = new Date()
    const day = [now.getFullYear(), now.getMonth() + 1, now.getDate()]
      .map((value, index) => String(value).padStart(index === 0 ? 4 : 2, '0')).join('')
    const store = transaction.objectStore(STORE)
    const sharedRequest = store.get(metadata.spaceIds.shared)
    const personalRequest = store.get(metadata.spaceIds.personal)
    personalRequest.onsuccess = () => {
      const shared = sharedRequest.result as StoredCipherEnvelope | undefined
      const personal = personalRequest.result as StoredCipherEnvelope | undefined
      if (!shared || !personal) return
      const backups = transaction.objectStore(SAVE_BACKUP_STORE)
      const added = backups.add({
        id: crypto.randomUUID(), day, createdAt: now.toISOString(), metadata, shared, personal,
      } satisfies Omit<SavedVaultBackup, 'sequence'>)
      added.onsuccess = () => trimSavedVaultBackups(backups)
    }
  }
}

async function savedBackupRequest<T>(mode: IDBTransactionMode, request: (store: IDBObjectStore) => IDBRequest<T>): Promise<T> {
  const database = await openDatabase()
  return new Promise((resolve, reject) => {
    const transaction = database.transaction(SAVE_BACKUP_STORE, mode)
    const pending = request(transaction.objectStore(SAVE_BACKUP_STORE))
    transaction.oncomplete = () => { database.close(); resolve(pending.result) }
    transaction.onabort = () => { database.close(); reject(transaction.error ?? new Error(t('自動バックアップの保留を読めませんでした。'))) }
  })
}

export function readNextSavedVaultBackup(): Promise<SavedVaultBackup | undefined> {
  return savedBackupRequest('readonly', store => store.getAll(undefined, 1)).then(rows => rows[0])
}

export async function acknowledgeSavedVaultBackup(sequence: number): Promise<void> {
  await savedBackupRequest('readwrite', store => store.delete(sequence))
}

function sameStoredValue(left: unknown, right: unknown): boolean {
  return JSON.stringify(left) === JSON.stringify(right)
}

/** Writes the candidate ciphertext beside the active vault; active records are untouched. */
export async function stageUnlockKeyChange(stage: UnlockKeyChangeStage): Promise<void> {
  const database = await openDatabase()
  return new Promise((resolve, reject) => {
    const transaction = database.transaction(UNLOCK_KEY_STAGE_STORE, 'readwrite')
    transaction.objectStore(UNLOCK_KEY_STAGE_STORE).put(stage)
    transaction.oncomplete = () => { database.close(); resolve() }
    transaction.onerror = () => { database.close(); reject(new Error(t('新しい解錠鍵の一時保存を完了できませんでした。'))) }
    transaction.onabort = () => { database.close(); reject(new Error(t('新しい解錠鍵の一時保存を中止しました。'))) }
  })
}

export async function readUnlockKeyChangeStage(id: string): Promise<UnlockKeyChangeStage | undefined> {
  const database = await openDatabase()
  return new Promise((resolve, reject) => {
    const transaction = database.transaction(UNLOCK_KEY_STAGE_STORE, 'readonly')
    const request = transaction.objectStore(UNLOCK_KEY_STAGE_STORE).get(id)
    transaction.oncomplete = () => { database.close(); resolve(request.result as UnlockKeyChangeStage | undefined) }
    transaction.onerror = () => { database.close(); reject(new Error(t('新しい解錠鍵の一時保存を読み戻せませんでした。'))) }
    transaction.onabort = () => { database.close(); reject(new Error(t('新しい解錠鍵の一時保存の読戻しを中止しました。'))) }
  })
}

export async function discardUnlockKeyChangeStage(id: string): Promise<void> {
  const database = await openDatabase()
  return new Promise((resolve, reject) => {
    const transaction = database.transaction(UNLOCK_KEY_STAGE_STORE, 'readwrite')
    transaction.objectStore(UNLOCK_KEY_STAGE_STORE).delete(id)
    transaction.oncomplete = () => { database.close(); resolve() }
    transaction.onerror = () => { database.close(); reject(new Error(t('新しい解錠鍵の一時保存を消せませんでした。'))) }
    transaction.onabort = () => { database.close(); reject(new Error(t('新しい解錠鍵の一時保存の削除を中止しました。'))) }
  })
}

/** A stage this old was left by a change that never finished; a running change promotes within seconds. */
export const STALE_UNLOCK_KEY_STAGE_MS = 60 * 60 * 1000

/**
 * Removes unlock-key change stages left behind by an interrupted change. They hold wraps under a
 * key that was never committed here; a change the server already accepted is adopted from the
 * server on the next sync instead. Stages younger than the limit may belong to a change in progress.
 */
export async function discardStaleUnlockKeyChangeStages(now = Date.now()): Promise<number> {
  const database = await openDatabase()
  return new Promise((resolve, reject) => {
    const transaction = database.transaction(UNLOCK_KEY_STAGE_STORE, 'readwrite')
    const store = transaction.objectStore(UNLOCK_KEY_STAGE_STORE)
    let removed = 0
    const cursorRequest = store.openCursor()
    cursorRequest.onsuccess = () => {
      const cursor = cursorRequest.result
      if (!cursor) return
      const createdAt = Date.parse(String((cursor.value as Partial<UnlockKeyChangeStage>).createdAt))
      if (!Number.isFinite(createdAt) || now - createdAt >= STALE_UNLOCK_KEY_STAGE_MS) { cursor.delete(); removed += 1 }
      cursor.continue()
    }
    transaction.oncomplete = () => { database.close(); resolve(removed) }
    transaction.onerror = () => { database.close(); reject(new Error(t('古い解錠鍵の一時保存を消せませんでした。'))) }
    transaction.onabort = () => { database.close(); reject(new Error(t('古い解錠鍵の一時保存の削除を中止しました。'))) }
  })
}

/** Promotes both Spaces and metadata in one CAS-checked IndexedDB transaction. */
export async function promoteUnlockKeyChange(id: string, signal?: AbortSignal): Promise<void> {
  signal?.throwIfAborted()
  const database = await openDatabase()
  try { signal?.throwIfAborted() } catch (error) { database.close(); throw error }
  return new Promise((resolve, reject) => {
    const notify = savedBackupListener
    const stores = [STORE, METADATA_STORE, UNLOCK_KEY_STAGE_STORE]
    if (notify) stores.push(SAVE_BACKUP_STORE)
    // A device-local signer may drop its fallback after this commit.
    const transaction = database.transaction(stores, 'readwrite', { durability: 'strict' })
    const records = transaction.objectStore(STORE)
    const metadata = transaction.objectStore(METADATA_STORE)
    const stages = transaction.objectStore(UNLOCK_KEY_STAGE_STORE)
    let conflict = false
    const abort = () => { try { transaction.abort() } catch { /* The transaction may have completed. */ } }
    const cleanup = () => signal?.removeEventListener('abort', abort)
    transaction.oncomplete = () => { cleanup(); database.close(); resolve(); notify?.() }
    transaction.onabort = () => {
      cleanup(); database.close()
      reject(signal?.aborted ? signal.reason ?? new DOMException(t('端末内保存を中止しました。'), 'AbortError')
        : conflict ? new LocalVaultWriteConflict(t('端末内の金庫が更新されました。')) : new Error(t('新しい解錠鍵の確定を完了できませんでした。')))
    }
    signal?.addEventListener('abort', abort, { once: true })
    const stageRequest = stages.get(id)
    stageRequest.onsuccess = () => {
      const stage = stageRequest.result as UnlockKeyChangeStage | undefined
      if (!stage) { conflict = true; abort(); return }
      let pending = stage.expectedRecords.length + 1
      const promote = () => {
        pending -= 1
        if (pending !== 0) return
        for (const replacement of stage.replacementRecords) records.put(replacement)
        metadata.put(stage.replacementMetadata)
        stages.delete(id)
        if (notify) enqueueSavedVaultBackup(transaction)
      }
      for (const expected of stage.expectedRecords) {
        const request = records.get(expected.spaceId)
        request.onsuccess = () => {
          if (!sameStoredValue(request.result, expected)) { conflict = true; abort(); return }
          promote()
        }
      }
      const metadataRequest = metadata.get('organization')
      metadataRequest.onsuccess = () => {
        if (!sameStoredValue(metadataRequest.result, stage.expectedMetadata)) { conflict = true; abort(); return }
        promote()
      }
    }
  })
}

async function run<T>(mode: IDBTransactionMode, operation: (store: IDBObjectStore) => IDBRequest<T>): Promise<T> {
  const database = await openDatabase()
  return new Promise((resolve, reject) => {
    const transaction = database.transaction(STORE, mode)
    const result = operation(transaction.objectStore(STORE))
    // A request can succeed and the transaction still abort (quota, version change), so resolve only
    // once the transaction has committed.
    result.onerror = () => reject(new Error(t('端末内の暗号化金庫を操作できませんでした。')))
    transaction.oncomplete = () => { database.close(); resolve(result.result) }
    transaction.onerror = () => { database.close(); reject(new Error(t('端末内保存を完了できませんでした。'))) }
    transaction.onabort = () => { database.close(); reject(new Error(t('端末内保存を中止しました。'))) }
  })
}

async function runMetadata<T>(mode: IDBTransactionMode, operation: (store: IDBObjectStore) => IDBRequest<T>): Promise<T> {
  const database = await openDatabase()
  return new Promise((resolve, reject) => {
    const transaction = database.transaction(METADATA_STORE, mode)
    const result = operation(transaction.objectStore(METADATA_STORE))
    result.onerror = () => reject(new Error(t('端末内の会社管理鍵情報を操作できませんでした。')))
    transaction.oncomplete = () => { database.close(); resolve(result.result) }
    transaction.onerror = () => { database.close(); reject(new Error(t('会社管理鍵情報の保存を完了できませんでした。'))) }
    transaction.onabort = () => { database.close(); reject(new Error(t('会社管理鍵情報の保存を中止しました。'))) }
  })
}

interface LocalTrustCheckpoint {
  revision: number
  digest: string
}

export function useOnlyTrustCheckpoint(
  recordId: string,
  next?: UseOnlyTrustCheckpoint,
): Promise<UseOnlyTrustCheckpoint | undefined> {
  return deviceTrustCheckpoint(recordId, /^[A-Za-z0-9_-]{43}$/u, next)
}

const REVOCATION_HASH = /^[0-9a-f]{64}$/u

export async function readRevocationHistoryHead(organizationId: string): Promise<RevocationHead | null> {
  if (!isIdentityUuid(organizationId)) throw new Error('REVOCATION_HISTORY_RECORD_INVALID')
  const current = await deviceTrustCheckpoint(`revocation-history-v1:${organizationId}`, REVOCATION_HASH)
  return current ? { organizationId, revision: current.revision, hash: current.digest } : null
}

export async function storeRevocationHistoryHead(previous: RevocationHead | null, next: RevocationHead): Promise<void> {
  const { organizationId, revision, hash } = next
  if (!isIdentityUuid(organizationId) || !Number.isSafeInteger(revision) || revision < 1 || !REVOCATION_HASH.test(hash) ||
      (previous !== null && previous.organizationId !== organizationId)) {
    throw new Error('REVOCATION_HISTORY_RECORD_INVALID')
  }
  const expected = previous && { revision: previous.revision, digest: previous.hash }
  await deviceTrustCheckpoint(`revocation-history-v1:${organizationId}`, REVOCATION_HASH, { revision, digest: hash }, expected)
}

async function deviceTrustCheckpoint(
  recordId: string,
  validDigest: RegExp,
  next?: LocalTrustCheckpoint,
  expected?: LocalTrustCheckpoint | null,
): Promise<LocalTrustCheckpoint | undefined> {
  const database = await openDatabase()
  return new Promise((resolve, reject) => {
    const transaction = database.transaction(USE_ONLY_TRUST_STORE, next ? 'readwrite' : 'readonly')
    const store = transaction.objectStore(USE_ONLY_TRUST_STORE)
    const read = store.get(recordId)
    let invalid = false
    read.onsuccess = () => {
      const current: LocalTrustCheckpoint | undefined = read.result
      const changedSinceRead = expected !== undefined &&
        (current?.revision !== expected?.revision || current?.digest !== expected?.digest)
      if (changedSinceRead || (current !== undefined && (!current || !Number.isSafeInteger(current.revision) ||
          current.revision < 1 || typeof current.digest !== 'string' || !validDigest.test(current.digest) ||
          (next && (next.revision < current.revision ||
            (next.revision === current.revision && next.digest !== current.digest)))))) {
        invalid = true
        transaction.abort()
        return
      }
      if (next && next.revision !== current?.revision) store.put(next, recordId)
    }
    transaction.oncomplete = () => { database.close(); resolve(next ?? read.result) }
    transaction.onabort = () => {
      database.close()
      reject(new Error(invalid ? t('端末の信頼記録の世代が一致しません。') : t('端末の信頼記録の保存に失敗しました。')))
    }
  })
}

interface VaultBeforeRestore {
  metadata: StoredVaultMetadata
  spaces: Pick<StoredCipherEnvelope, 'spaceId' | 'revision' | 'envelope'>[]
  isCurrent: () => boolean
}

/** How many records there are, whoever they belong to. */
export async function countStoredVaultRecords(): Promise<{ envelopes: number; metadata: number }> {
  const database = await openDatabase()
  return new Promise((resolve, reject) => {
    const transaction = database.transaction([STORE, METADATA_STORE], 'readonly')
    const envelopes = transaction.objectStore(STORE).count()
    const metadata = transaction.objectStore(METADATA_STORE).count()
    transaction.oncomplete = () => { database.close(); resolve({ envelopes: envelopes.result, metadata: metadata.result }) }
    transaction.onerror = () => { database.close(); reject(new Error(t('端末内の暗号化金庫を操作できませんでした。'))) }
  })
}

async function replaceAll(records: StoredCipherEnvelope[], metadata: StoredVaultMetadata, expected?: VaultBeforeRestore): Promise<void> {
  const database = await openDatabase()
  return new Promise((resolve, reject) => {
    const transaction = database.transaction([STORE, METADATA_STORE], 'readwrite')
    const envelopes = transaction.objectStore(STORE)
    const vaultMetadata = transaction.objectStore(METADATA_STORE)
    const replace = () => {
      if (expected && !expected.isCurrent()) { transaction.abort(); return }
      envelopes.clear()
      for (const record of records) envelopes.put(record)
      vaultMetadata.clear()
      vaultMetadata.put(metadata)
    }
    if (expected) {
      let unchecked = expected.spaces.length + 1
      const check = (matches: boolean) => {
        if (!matches) { transaction.abort(); return }
        unchecked -= 1
        if (unchecked === 0) replace()
      }
      const identity = vaultMetadata.get('organization')
      identity.onsuccess = () => check(sameStoredValue(identity.result, expected.metadata))
      for (const space of expected.spaces) {
        const read = envelopes.get(space.spaceId)
        read.onsuccess = () => {
          const current = read.result as StoredCipherEnvelope | undefined
          check(current?.revision === space.revision && sameStoredValue(current.envelope, space.envelope))
        }
      }
    } else {
      replace()
    }
    transaction.oncomplete = () => { database.close(); resolve() }
    transaction.onerror = () => { database.close(); reject(new Error(t('暗号化バックアップの復元を完了できませんでした。'))) }
    transaction.onabort = () => { database.close(); reject(new Error(t('暗号化バックアップの復元を中止しました。'))) }
  })
}

async function replaceMetadata(expected: StoredVaultMetadata, replacement: StoredVaultMetadata): Promise<void> {
  const database = await openDatabase()
  return new Promise((resolve, reject) => {
    const transaction = database.transaction(METADATA_STORE, 'readwrite')
    const store = transaction.objectStore(METADATA_STORE)
    let conflict = false
    const read = store.get('organization')
    read.onsuccess = () => {
      if (!sameStoredValue(read.result, expected)) { conflict = true; transaction.abort(); return }
      store.put(replacement)
    }
    transaction.oncomplete = () => { database.close(); resolve() }
    transaction.onabort = () => {
      database.close()
      reject(conflict ? new LocalVaultWriteConflict(t('端末内の利用者情報が更新されました。'))
        : new Error(t('会社管理鍵情報の保存を中止しました。')))
    }
    transaction.onerror = () => { database.close(); reject(new Error(t('会社管理鍵情報の保存を完了できませんでした。'))) }
  })
}

export class LocalVaultWriteConflict extends Error {}

/** Commit checked envelope writes together with their optional sync checkpoint. */
export async function commitEntryEnvelopes(edits: {
  expected: Pick<StoredCipherEnvelope, 'spaceId' | 'revision' | 'envelope'>
  replacement?: StoredCipherEnvelope
}[], checkpoint?: {
  metadata: StoredVaultMetadata
  expectedConfig: EncryptedSyncConfig
  managementWrap?: { expected: WrappedSpaceKey | undefined; replacement: WrappedSpaceKey }
  ownerChange?: { expected: string; replacement: string; promoteToOwner?: boolean }
}, options: { signal?: AbortSignal } = {}): Promise<void> {
  options.signal?.throwIfAborted()
  const database = await openDatabase()
  try { options.signal?.throwIfAborted() } catch (error) { database.close(); throw error }
  return new Promise((resolve, reject) => {
    const notify = !checkpoint && edits.some(edit => edit.replacement) ? savedBackupListener : undefined
    const stores = checkpoint || notify ? [STORE, METADATA_STORE] : [STORE]
    if (notify) stores.push(SAVE_BACKUP_STORE)
    const transaction = database.transaction(stores, 'readwrite')
    const store = transaction.objectStore(STORE)
    let conflict = false
    let unchecked = edits.length
    const abortTransaction = () => { try { transaction.abort() } catch { /* The transaction may have completed. */ } }
    const cleanup = () => options.signal?.removeEventListener('abort', abortTransaction)
    const abortConflict = () => { conflict = true; transaction.abort() }
    transaction.oncomplete = () => { cleanup(); database.close(); resolve(); notify?.() }
    transaction.onabort = () => {
      cleanup()
      database.close()
      reject(options.signal?.aborted ? options.signal.reason ?? new DOMException(t('端末内保存を中止しました。'), 'AbortError')
        : conflict ? new LocalVaultWriteConflict(t('端末内の金庫が更新されました。')) : new Error(t('端末内保存を完了できませんでした。')))
    }
    options.signal?.addEventListener('abort', abortTransaction, { once: true })
    if (options.signal?.aborted) { abortTransaction(); return }
    if (checkpoint) {
      const metadataStore = transaction.objectStore(METADATA_STORE)
      const read = metadataStore.get('organization')
      read.onsuccess = () => {
        if (options.signal?.aborted) { abortTransaction(); return }
        const current = read.result as StoredVaultMetadata | undefined
        const encrypted = current?.encryptedSyncConfig
        const management = checkpoint.managementWrap
        const ownerChange = checkpoint.ownerChange
        if (!current || !encrypted || encrypted.iv !== checkpoint.expectedConfig.iv || encrypted.ciphertext !== checkpoint.expectedConfig.ciphertext) {
          abortConflict()
          return
        }
        if ((management && !sameStoredValue(current.wrappedManagementKey, management.expected)) ||
            (ownerChange && current.ownerUserId !== ownerChange.expected)) {
          abortConflict()
          return
        }
        metadataStore.put({
          ...current, encryptedSyncConfig: checkpoint.metadata.encryptedSyncConfig, savedAt: checkpoint.metadata.savedAt,
          ...(management ? { wrappedManagementKey: management.replacement } : {}),
          ...(ownerChange ? { ownerUserId: ownerChange.replacement } : {}),
          ...(ownerChange?.promoteToOwner ? { role: 'owner' as const } : {}),
        })
      }
    }
    for (const { expected, replacement } of edits) {
      const request = store.get(expected.spaceId)
      request.onsuccess = () => {
        if (options.signal?.aborted) { abortTransaction(); return }
        const current = request.result as StoredCipherEnvelope | undefined
        if (!current || current.revision !== expected.revision || JSON.stringify(current.envelope) !== JSON.stringify(expected.envelope)) {
          abortConflict()
          return
        }
        if (replacement) store.put(replacement)
        unchecked -= 1
        if (notify && unchecked === 0) enqueueSavedVaultBackup(transaction)
      }
    }
  })
}

export const indexedDbEncryptedVaultStore: EncryptedVaultStore = {
  get: (spaceId) => run<StoredCipherEnvelope | undefined>('readonly', (store) => store.get(spaceId)),
  put: async (record) => { await run<IDBValidKey>('readwrite', (store) => store.put(record)) },
  remove: async (spaceId) => { await run<undefined>('readwrite', (store) => store.delete(spaceId) as IDBRequest<undefined>) },
  getMetadata: () => runMetadata<StoredVaultMetadata | undefined>('readonly', (store) => store.get('organization')),
  putMetadata: async (record) => { await runMetadata<IDBValidKey>('readwrite', (store) => store.put(record)) },
  replaceMetadata,
  putWithMetadata: (record, metadata, expected, expectedConfig, unchanged = []) => commitEntryEnvelopes([
    { expected: { ...expected, spaceId: record.spaceId }, replacement: record }, ...unchanged.map(item => ({ expected: item })),
  ], { metadata, expectedConfig }),
  replaceAll,
}
