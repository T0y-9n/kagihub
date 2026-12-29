import { decryptVaultEnvelope } from '../core/crypto'
import { indexedDbEncryptedVaultStore } from './encryptedVaultStore'

export interface DeviceLocalSigningKeyRow {
  schema_version: 1
  device_id: string
  signing_key_id: string
  key_generation: number
  algorithm: 'Ed25519'
  public_key_base64url: string
  nonce_base64url: string
  encrypted_pkcs8_base64url: string
  created_at: string
  row_sha256: string
  pending_rewrap?: Omit<DeviceLocalSigningKeyRow, 'pending_rewrap'>
}

export interface DeviceLocalUnlockStateRow {
  device_id: string
  last_unlock_epoch: number
  revision: number
  row_sha256: string
}

export interface DeviceLocalStore {
  listSigningKeys(): Promise<unknown[]>
  initialize(
    signingKey: DeviceLocalSigningKeyRow,
    unlockState: DeviceLocalUnlockStateRow,
    personalDek: Uint8Array,
  ): Promise<boolean>
  getUnlockState(deviceId: string): Promise<unknown | undefined>
  compareAndSwapUnlockState(
    deviceId: string,
    expected: DeviceLocalUnlockStateRow | null,
    next: DeviceLocalUnlockStateRow,
  ): Promise<boolean>
  compareAndSwapSigningKey?(
    expected: DeviceLocalSigningKeyRow,
    next: DeviceLocalSigningKeyRow,
  ): Promise<boolean>
  rotateSigningKey(
    expectedSigningKey: DeviceLocalSigningKeyRow,
    expectedUnlockState: DeviceLocalUnlockStateRow,
    nextSigningKey: DeviceLocalSigningKeyRow,
    nextUnlockState: DeviceLocalUnlockStateRow,
    personalDek: Uint8Array,
  ): Promise<boolean>
}

const DATABASE = 'key-vault-device-local-v1'
const SIGNING_KEYS = 'signing_keys'
const UNLOCK_STATE = 'unlock_state'
const VERSION = 1

function openDatabase(): Promise<IDBDatabase> {
  return new Promise((resolve, reject) => {
    const request = indexedDB.open(DATABASE, VERSION)
    request.onupgradeneeded = () => {
      const database = request.result
      if (!database.objectStoreNames.contains(SIGNING_KEYS)) {
        database.createObjectStore(SIGNING_KEYS, { keyPath: 'signing_key_id' })
      }
      if (!database.objectStoreNames.contains(UNLOCK_STATE)) {
        database.createObjectStore(UNLOCK_STATE, { keyPath: 'device_id' })
      }
    }
    request.onsuccess = () => resolve(request.result)
    request.onerror = () => reject(new Error('DEVICE_LOCAL_STORE_UNAVAILABLE'))
  })
}

async function runRequest<T>(
  storeName: string,
  mode: IDBTransactionMode,
  operation: (store: IDBObjectStore) => IDBRequest<T>,
): Promise<T> {
  const database = await openDatabase()
  return new Promise((resolve, reject) => {
    const transaction = database.transaction(storeName, mode)
    const request = operation(transaction.objectStore(storeName))
    let result: T
    request.onsuccess = () => { result = request.result }
    request.onerror = () => transaction.abort()
    transaction.oncomplete = () => { database.close(); resolve(result) }
    transaction.onerror = () => { database.close(); reject(new Error('DEVICE_LOCAL_STORE_WRITE_FAILED')) }
    transaction.onabort = () => { database.close(); reject(new Error('DEVICE_LOCAL_STORE_WRITE_FAILED')) }
  })
}

function sameUnlockState(left: unknown, right: DeviceLocalUnlockStateRow): boolean {
  if (!left || typeof left !== 'object' || Array.isArray(left)) return false
  const row = left as Record<string, unknown>
  return Object.keys(row).length === 4 &&
    row.device_id === right.device_id &&
    row.last_unlock_epoch === right.last_unlock_epoch &&
    row.revision === right.revision &&
    row.row_sha256 === right.row_sha256
}

function sameSigningKey(left: unknown, right: DeviceLocalSigningKeyRow): boolean {
  if (!left || typeof left !== 'object' || Array.isArray(left)) return false
  const row = left as Record<string, unknown>
  const keys = Object.keys(right) as Array<keyof DeviceLocalSigningKeyRow>
  return Object.keys(row).length === keys.length && keys.every((key) =>
    key === 'pending_rewrap' && right.pending_rewrap
      ? sameSigningKey(row.pending_rewrap, right.pending_rewrap)
      : row[key] === right[key])
}

export function withDeviceSigningKeyWrite<T>(operation: () => Promise<T>): Promise<T> {
  return navigator.locks.request('key-vault:device-signing-key-write', operation)
}

// Recheck after taking the same lock as offline vault rotation. An old tab must not
// initialize or replace the signing key using a DEK that has since been retired.
async function verifyActivePersonalDek(personalDek: Uint8Array): Promise<void> {
  const metadata = await indexedDbEncryptedVaultStore.getMetadata()
  if (!metadata) return // Device pairing can enroll before installing its local vault.
  const record = await indexedDbEncryptedVaultStore.get(metadata.spaceIds.personal)
  if (!record) throw new Error('DEVICE_SIGNING_KEY_DEK_INVALID')
  await decryptVaultEnvelope(record.envelope, personalDek)
}

export const indexedDbDeviceLocalStore: DeviceLocalStore & Required<Pick<DeviceLocalStore, 'compareAndSwapSigningKey'>> = {
  listSigningKeys: () => runRequest<unknown[]>(SIGNING_KEYS, 'readonly', (store) => store.getAll()),
  initialize: (signingKey, unlockState, personalDek) => withDeviceSigningKeyWrite(async () => {
    await verifyActivePersonalDek(personalDek)
    const database = await openDatabase()
    return new Promise((resolve, reject) => {
      const transaction = database.transaction([SIGNING_KEYS, UNLOCK_STATE], 'readwrite')
      const signingKeys = transaction.objectStore(SIGNING_KEYS)
      const unlockStates = transaction.objectStore(UNLOCK_STATE)
      const keyCount = signingKeys.count()
      const currentUnlock = unlockStates.get(unlockState.device_id)
      let initialized = false
      const maybeInitialize = () => {
        if (initialized) return
        if (keyCount.readyState !== 'done' || currentUnlock.readyState !== 'done') return
        if (keyCount.result === 0 && currentUnlock.result === undefined) {
          signingKeys.add(signingKey)
          unlockStates.add(unlockState)
          initialized = true
        }
      }
      keyCount.onsuccess = maybeInitialize
      currentUnlock.onsuccess = maybeInitialize
      keyCount.onerror = () => transaction.abort()
      currentUnlock.onerror = () => transaction.abort()
      transaction.oncomplete = () => { database.close(); resolve(initialized) }
      transaction.onerror = () => { database.close(); reject(new Error('DEVICE_LOCAL_STORE_WRITE_FAILED')) }
      transaction.onabort = () => { database.close(); reject(new Error('DEVICE_LOCAL_STORE_WRITE_FAILED')) }
    })
  }),
  getUnlockState: (deviceId) => runRequest<unknown | undefined>(UNLOCK_STATE, 'readonly', (store) => store.get(deviceId)),
  compareAndSwapUnlockState: async (deviceId, expected, next) => {
    const database = await openDatabase()
    return new Promise((resolve, reject) => {
      const transaction = database.transaction(UNLOCK_STATE, 'readwrite')
      const store = transaction.objectStore(UNLOCK_STATE)
      const request = store.get(deviceId)
      let matched = false
      request.onsuccess = () => {
        const current = request.result as unknown
        matched = expected === null ? current === undefined : sameUnlockState(current, expected)
        if (matched) store.put(next)
      }
      request.onerror = () => transaction.abort()
      transaction.oncomplete = () => { database.close(); resolve(matched) }
      transaction.onerror = () => { database.close(); reject(new Error('DEVICE_LOCAL_STORE_WRITE_FAILED')) }
      transaction.onabort = () => { database.close(); reject(new Error('DEVICE_LOCAL_STORE_WRITE_FAILED')) }
    })
  },
  compareAndSwapSigningKey: async (expected, next) => {
    const database = await openDatabase()
    return new Promise((resolve, reject) => {
      const transaction = database.transaction(SIGNING_KEYS, 'readwrite', { durability: 'strict' })
      const store = transaction.objectStore(SIGNING_KEYS)
      const request = store.get(expected.signing_key_id)
      let matched = false
      request.onsuccess = () => {
        matched = sameSigningKey(request.result, expected)
        if (matched) store.put(next)
      }
      request.onerror = () => transaction.abort()
      transaction.oncomplete = () => { database.close(); resolve(matched) }
      transaction.onabort = () => { database.close(); reject(new Error('DEVICE_LOCAL_STORE_WRITE_FAILED')) }
    })
  },
  rotateSigningKey: (expectedSigningKey, expectedUnlockState, nextSigningKey, nextUnlockState, personalDek) => withDeviceSigningKeyWrite(async () => {
    await verifyActivePersonalDek(personalDek)
    const database = await openDatabase()
    return new Promise((resolve, reject) => {
      const transaction = database.transaction([SIGNING_KEYS, UNLOCK_STATE], 'readwrite')
      const signingKeys = transaction.objectStore(SIGNING_KEYS)
      const unlockStates = transaction.objectStore(UNLOCK_STATE)
      const currentKeys = signingKeys.getAll()
      const currentUnlock = unlockStates.get(expectedUnlockState.device_id)
      let matched = false
      const maybeRotate = () => {
        if (matched || currentKeys.readyState !== 'done' || currentUnlock.readyState !== 'done') return
        matched = currentKeys.result.length === 1 &&
          sameSigningKey(currentKeys.result[0], expectedSigningKey) &&
          sameUnlockState(currentUnlock.result, expectedUnlockState)
        if (!matched) return
        signingKeys.delete(expectedSigningKey.signing_key_id)
        signingKeys.add(nextSigningKey)
        unlockStates.put(nextUnlockState)
      }
      currentKeys.onsuccess = maybeRotate
      currentUnlock.onsuccess = maybeRotate
      currentKeys.onerror = () => transaction.abort()
      currentUnlock.onerror = () => transaction.abort()
      transaction.oncomplete = () => { database.close(); resolve(matched) }
      transaction.onerror = () => { database.close(); reject(new Error('DEVICE_LOCAL_STORE_WRITE_FAILED')) }
      transaction.onabort = () => { database.close(); reject(new Error('DEVICE_LOCAL_STORE_WRITE_FAILED')) }
    })
  }),
}
