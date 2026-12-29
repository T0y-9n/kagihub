import { invoke, isTauri } from '@tauri-apps/api/core'
import { receiveVaultRotationKey, type TrustedVaultRotationSigner, type VaultRotationRecord } from '../core/vaultRotationRecord'
import { openVaultRotationEnvelope, type VaultRotationDestination, type VaultRotationEnvelope } from '../core/vaultRotationEnvelope'
import type { VaultEnvelope } from '../core/types'
import { fromBase64Url, toBase64Url } from '../core/encoding'

const DATABASE = 'key-vault-recipient-keys'
const STORE = 'recipient_keys'
const KEY_ALGORITHM = { name: 'ECDH', namedCurve: 'P-256' }

interface VaultRecipientKeyRow {
  organizationId: string
  deviceId: string
  publicKey: string
  privateKey: CryptoKey
}

function openDatabase(): Promise<IDBDatabase> {
  return new Promise((resolve, reject) => {
    const request = indexedDB.open(DATABASE, 1)
    request.onupgradeneeded = () => {
      request.result.createObjectStore(STORE, { keyPath: ['organizationId', 'deviceId'] })
    }
    request.onsuccess = () => resolve(request.result)
    request.onerror = () => reject(request.error)
  })
}

function readRecipientKey(
  database: IDBDatabase,
  key: [string, string],
  candidate?: VaultRecipientKeyRow,
): Promise<VaultRecipientKeyRow | undefined> {
  return new Promise((resolve, reject) => {
    const transaction = database.transaction(STORE, candidate ? 'readwrite' : 'readonly')
    const store = transaction.objectStore(STORE)
    const read = store.get(key)
    let result: VaultRecipientKeyRow | undefined
    read.onsuccess = () => {
      result = read.result
      if (result === undefined && candidate) {
        store.add(candidate)
        result = candidate
      }
    }
    transaction.oncomplete = () => resolve(result)
    transaction.onabort = () => reject(transaction.error ?? new Error('VAULT_RECIPIENT_KEY_STORE_ABORTED'))
  })
}

function readPublicKey(row: VaultRecipientKeyRow | undefined): string {
  if (!row || typeof row.publicKey !== 'string' || !(row.privateKey instanceof CryptoKey)) {
    throw new Error('VAULT_RECIPIENT_KEY_INVALID')
  }
  const { privateKey, publicKey } = row
  const encoded = fromBase64Url(publicKey)
  const algorithm = privateKey.algorithm as EcKeyAlgorithm
  if (encoded.length !== 65 || encoded[0] !== 4 || toBase64Url(encoded) !== publicKey ||
      privateKey.type !== 'private' || privateKey.extractable ||
      algorithm.name !== KEY_ALGORITHM.name || algorithm.namedCurve !== KEY_ALGORITHM.namedCurve ||
      privateKey.usages.length !== 1 || privateKey.usages[0] !== 'deriveBits') {
    throw new Error('VAULT_RECIPIENT_KEY_INVALID')
  }
  return publicKey
}

export async function ensureVaultRecipientPublicKey(organizationId: string, deviceId: string): Promise<string> {
  if (!organizationId || !deviceId) throw new Error('VAULT_RECIPIENT_KEY_SCOPE_REQUIRED')
  const database = await openDatabase()
  try {
    const key: [string, string] = [organizationId, deviceId]
    const existing = await readRecipientKey(database, key)
    if (existing !== undefined) return readPublicKey(existing)

    const pair = await crypto.subtle.generateKey(KEY_ALGORITHM, false, ['deriveBits'])
    const publicKey = toBase64Url(new Uint8Array(await crypto.subtle.exportKey('raw', pair.publicKey)))
    // Re-read in the write transaction so another tab's committed key always wins.
    return readPublicKey(await readRecipientKey(database, key, {
      organizationId, deviceId, publicKey, privateKey: pair.privateKey,
    }))
  } finally {
    database.close()
  }
}

export async function receiveStoredVaultRotationKey(
  destination: VaultRotationDestination,
  envelope: VaultRotationEnvelope,
  encryptedBody: VaultEnvelope,
  signed: { record: VaultRotationRecord; signature: string },
  trustedSigner: TrustedVaultRotationSigner,
): Promise<Uint8Array> {
  return receiveVaultRotationKey(destination, envelope, encryptedBody, signed, trustedSigner, openStoredEnvelope)
}

async function openStoredEnvelope(envelope: VaultRotationEnvelope, destination: VaultRotationDestination): Promise<Uint8Array> {
  if (isTauri()) {
    const encoded = await invoke<string>('vault_recipient_open_rotation', { destination, envelope })
    const dek = fromBase64Url(encoded)
    if (dek.length === 32 && toBase64Url(dek) === encoded) return dek
    dek.fill(0)
    throw new Error('VAULT_RECIPIENT_KEY_INVALID')
  }
  const database = await openDatabase()
  try {
    const row = await readRecipientKey(database, [destination.organizationId, destination.deviceId])
    if (!row) throw new Error('VAULT_RECIPIENT_KEY_INVALID')
    const publicKey = readPublicKey(row)
    return await openVaultRotationEnvelope(envelope, destination, { publicKey, privateKey: row.privateKey })
  } finally {
    database.close()
  }
}
