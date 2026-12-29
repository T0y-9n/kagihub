import { invoke, isTauri } from '@tauri-apps/api/core'
import { validateKeyFile, type KeyFileV1 } from '../../core'

interface NativeKeyFileResult {
  name: string
  contents: string
}

export interface RememberedKeyFile {
  name: string
  value: KeyFileV1
}

async function decode(result: NativeKeyFileResult | null): Promise<RememberedKeyFile | null> {
  if (result === null) return null
  if (!result || typeof result.name !== 'string' || result.name.length === 0 || typeof result.contents !== 'string') {
    throw new Error('KEY_FILE_NATIVE_RESPONSE_INVALID')
  }
  return { name: result.name, value: await validateKeyFile(JSON.parse(result.contents) as unknown) }
}

/**
 * The key file a paired device received from the approving device (see DeviceTransferV1.keyFile).
 * The desktop app only remembers where a picked .kvkey lives on disk; a phone has no such file, so the
 * received key file itself is kept in this device's own IndexedDB, apart from the encrypted vault store.
 * Like 1Password's Secret Key on a trusted device: this device plus the vault password opens the vault.
 */
const DEVICE_DATABASE = 'key-vault-device-key-file-v1'
const DEVICE_STORE = 'key_file'
const DEVICE_ROW = 'paired'
export const PAIRED_KEY_FILE_NAME = 'key-vault-paired.kvkey'

function openDeviceDatabase(): Promise<IDBDatabase> {
  return new Promise((resolve, reject) => {
    const request = indexedDB.open(DEVICE_DATABASE, 1)
    request.onupgradeneeded = () => {
      if (!request.result.objectStoreNames.contains(DEVICE_STORE)) request.result.createObjectStore(DEVICE_STORE)
    }
    request.onsuccess = () => resolve(request.result)
    request.onerror = () => reject(new Error('DEVICE_KEY_FILE_STORE_UNAVAILABLE'))
  })
}

async function onDeviceStore<T>(mode: IDBTransactionMode, run: (store: IDBObjectStore) => IDBRequest<T>): Promise<T> {
  const database = await openDeviceDatabase()
  return new Promise((resolve, reject) => {
    const transaction = database.transaction(DEVICE_STORE, mode)
    const request = run(transaction.objectStore(DEVICE_STORE))
    let result: T
    request.onsuccess = () => { result = request.result }
    transaction.oncomplete = () => { database.close(); resolve(result) }
    transaction.onerror = () => { database.close(); reject(new Error('DEVICE_KEY_FILE_STORE_FAILED')) }
    transaction.onabort = () => { database.close(); reject(new Error('DEVICE_KEY_FILE_STORE_FAILED')) }
  })
}

/** Keeps a received key file on this device so later unlocks need only the vault password. */
export async function rememberKeyFileOnDevice(value: KeyFileV1): Promise<void> {
  const checked = await validateKeyFile(value)
  await onDeviceStore('readwrite', (store) => store.put(checked, DEVICE_ROW))
}

export async function loadDeviceKeyFile(): Promise<RememberedKeyFile | null> {
  if (typeof indexedDB === 'undefined') return null
  const stored = await onDeviceStore<unknown>('readonly', (store) => store.get(DEVICE_ROW))
  if (stored === undefined) return null
  return { name: PAIRED_KEY_FILE_NAME, value: await validateKeyFile(stored) }
}

export async function forgetDeviceKeyFile(): Promise<void> {
  if (typeof indexedDB === 'undefined') return
  await onDeviceStore('readwrite', (store) => store.delete(DEVICE_ROW))
}

/** The desktop app's remembered .kvkey path first, then a key file received when this device was paired. */
export async function loadRememberedKeyFile(): Promise<RememberedKeyFile | null> {
  if (isTauri()) {
    const native = await decode(await invoke<NativeKeyFileResult | null>('load_remembered_key_file'))
    if (native) return native
  }
  return loadDeviceKeyFile()
}

export async function pickAndRememberKeyFile(): Promise<RememberedKeyFile | null> {
  if (!isTauri()) return null
  return decode(await invoke<NativeKeyFileResult | null>('pick_and_remember_key_file'))
}

