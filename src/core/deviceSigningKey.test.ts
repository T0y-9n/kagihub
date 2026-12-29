import { describe, expect, it } from 'vitest'
import type {
  DeviceLocalSigningKeyRow,
  DeviceLocalStore,
  DeviceLocalUnlockStateRow,
} from '../storage/deviceLocalStore'
import { VaultSignerHolder } from './deviceIdentity'
import { prepareDeviceSigner, projectVerifiedEd25519Raw32, rotateDeviceSigner } from './deviceSigningKey'
import { fromBase64Url, toBase64Url } from './encoding'

class MemoryDeviceLocalStore implements DeviceLocalStore {
  signingKeys: unknown[] = []
  unlockState: unknown | undefined
  rejectCas = false

  async listSigningKeys(): Promise<unknown[]> { return structuredClone(this.signingKeys) }
  async initialize(record: DeviceLocalSigningKeyRow, unlockState: DeviceLocalUnlockStateRow): Promise<boolean> {
    if (this.signingKeys.length !== 0 || this.unlockState !== undefined) return false
    this.signingKeys.push(structuredClone(record))
    this.unlockState = structuredClone(unlockState)
    return true
  }
  async getUnlockState(): Promise<unknown | undefined> { return structuredClone(this.unlockState) }
  async compareAndSwapUnlockState(
    _deviceId: string,
    expected: DeviceLocalUnlockStateRow | null,
    next: DeviceLocalUnlockStateRow,
  ): Promise<boolean> {
    if (this.rejectCas) return false
    if (expected === null ? this.unlockState !== undefined : JSON.stringify(this.unlockState) !== JSON.stringify(expected)) return false
    this.unlockState = structuredClone(next)
    return true
  }
  async rotateSigningKey(
    expectedSigningKey: DeviceLocalSigningKeyRow,
    expectedUnlockState: DeviceLocalUnlockStateRow,
    nextSigningKey: DeviceLocalSigningKeyRow,
    nextUnlockState: DeviceLocalUnlockStateRow,
  ): Promise<boolean> {
    if (this.rejectCas || this.signingKeys.length !== 1 ||
        JSON.stringify(this.signingKeys[0]) !== JSON.stringify(expectedSigningKey) ||
        JSON.stringify(this.unlockState) !== JSON.stringify(expectedUnlockState)) return false
    this.signingKeys = [structuredClone(nextSigningKey)]
    this.unlockState = structuredClone(nextUnlockState)
    return true
  }
}

const DEVICE_A = '11111111-1111-4111-8111-111111111111'
const DEVICE_B = '22222222-2222-4222-8222-222222222222'

describe('device signing key custody', () => {
  it('persists only the encrypted device-local record and advances a separate durable unlock epoch', async () => {
    const store = new MemoryDeviceLocalStore()
    const dek = crypto.getRandomValues(new Uint8Array(32))
    const firstHolder = new VaultSignerHolder()
    const first = await prepareDeviceSigner(firstHolder, store, dek, DEVICE_A)

    expect(firstHolder.unlocked).toBe(true)
    expect(first).toMatchObject({ deviceId: DEVICE_A, keyGeneration: 1, unlockEpoch: 1 })
    expect(Object.keys(store.signingKeys[0] as object).sort()).toEqual([
      'algorithm', 'created_at', 'device_id', 'encrypted_pkcs8_base64url', 'key_generation',
      'nonce_base64url', 'public_key_base64url', 'row_sha256', 'schema_version', 'signing_key_id',
    ])
    expect(store.unlockState).toMatchObject({ device_id: DEVICE_A, last_unlock_epoch: 1, revision: 1 })

    firstHolder.clear()
    const secondHolder = new VaultSignerHolder()
    const second = await prepareDeviceSigner(secondHolder, store, dek, DEVICE_A)
    expect(second).toMatchObject({
      deviceId: first.deviceId,
      signingKeyId: first.signingKeyId,
      keyGeneration: first.keyGeneration,
      publicKeyBase64Url: first.publicKeyBase64Url,
      unlockEpoch: 2,
    })
    expect(store.unlockState).toMatchObject({ last_unlock_epoch: 2, revision: 2 })
  })

  it('keeps the public key authenticated before the personal vault key arrived', async () => {
    const store = new MemoryDeviceLocalStore()
    const dek = crypto.getRandomValues(new Uint8Array(32))
    const enrolled = await crypto.subtle.generateKey('Ed25519', true, ['sign', 'verify'])
    const spki = toBase64Url(new Uint8Array(await crypto.subtle.exportKey('spki', enrolled.publicKey)))
    const first = await prepareDeviceSigner(new VaultSignerHolder(), store, dek, DEVICE_A, () => true, enrolled)
    expect(first.publicKeyBase64Url).toBe(spki)

    const retry = await prepareDeviceSigner(new VaultSignerHolder(), store, dek, DEVICE_A, () => true, enrolled)
    expect(retry.publicKeyBase64Url).toBe(spki)
    const other = await crypto.subtle.generateKey('Ed25519', true, ['sign', 'verify'])
    await expect(prepareDeviceSigner(new VaultSignerHolder(), store, dek, DEVICE_A, () => true, other))
      .rejects.toThrow('DEVICE_SIGNING_KEY_BINDING_MISMATCH')
  })

  it('fails closed on device mismatch, record tampering, and wrong DEK', async () => {
    const store = new MemoryDeviceLocalStore()
    const dek = crypto.getRandomValues(new Uint8Array(32))
    await prepareDeviceSigner(new VaultSignerHolder(), store, dek, DEVICE_A)
    await expect(prepareDeviceSigner(new VaultSignerHolder(), store, dek, DEVICE_B)).rejects.toThrow('BINDING_MISMATCH')

    const wrongDek = crypto.getRandomValues(new Uint8Array(32))
    await expect(prepareDeviceSigner(new VaultSignerHolder(), store, wrongDek, DEVICE_A)).rejects.toThrow('INVALID')

    const row = store.signingKeys[0] as DeviceLocalSigningKeyRow
    store.signingKeys[0] = { ...row, key_generation: 2 }
    await expect(prepareDeviceSigner(new VaultSignerHolder(), store, dek, DEVICE_A)).rejects.toThrow('INVALID')
  })

  it('does not silently choose one of multiple signing records', async () => {
    const store = new MemoryDeviceLocalStore()
    const dek = crypto.getRandomValues(new Uint8Array(32))
    await prepareDeviceSigner(new VaultSignerHolder(), store, dek, DEVICE_A)
    store.signingKeys.push(structuredClone(store.signingKeys[0]))
    await expect(prepareDeviceSigner(new VaultSignerHolder(), store, dek, DEVICE_A)).rejects.toThrow('MULTIPLE_RECORDS')
  })

  it('does not recreate a missing key over an existing unlock ledger', async () => {
    const store = new MemoryDeviceLocalStore()
    store.unlockState = { device_id: DEVICE_A, last_unlock_epoch: 1, revision: 1, row_sha256: '0'.repeat(64) }
    await expect(prepareDeviceSigner(
      new VaultSignerHolder(),
      store,
      crypto.getRandomValues(new Uint8Array(32)),
      DEVICE_A,
    )).rejects.toThrow('INITIALIZATION_CONFLICT')
    expect(store.signingKeys).toEqual([])
  })

  it('does not unlock when durable epoch CAS fails or state is tampered', async () => {
    const store = new MemoryDeviceLocalStore()
    const holder = new VaultSignerHolder()
    const dek = crypto.getRandomValues(new Uint8Array(32))
    await prepareDeviceSigner(holder, store, dek, DEVICE_A)
    holder.clear()
    const validUnlockState = structuredClone(store.unlockState)
    store.unlockState = undefined
    await expect(prepareDeviceSigner(holder, store, dek, DEVICE_A)).rejects.toThrow('UNLOCK_STATE_INVALID')
    expect(holder.unlocked).toBe(false)

    store.unlockState = validUnlockState
    store.rejectCas = true
    await expect(prepareDeviceSigner(holder, store, dek, DEVICE_A)).rejects.toThrow('CAS_CONFLICT')
    expect(holder.unlocked).toBe(false)

    store.rejectCas = false
    await prepareDeviceSigner(holder, store, dek, DEVICE_A)
    holder.clear()
    const intactUnlock = store.unlockState as DeviceLocalUnlockStateRow
    store.unlockState = { ...intactUnlock, last_unlock_epoch: intactUnlock.last_unlock_epoch + 5 }
    await expect(prepareDeviceSigner(holder, store, dek, DEVICE_A)).rejects.toThrow('UNLOCK_STATE_INVALID')
    expect(holder.unlocked).toBe(false)

    store.unlockState = { ...intactUnlock, last_unlock_epoch: 0 }
    await expect(prepareDeviceSigner(holder, store, dek, DEVICE_A)).rejects.toThrow('UNLOCK_STATE_INVALID')
    expect(holder.unlocked).toBe(false)
  })

  it('does not persist a device key wrapped under a zeroized DEK', async () => {
    const store = new MemoryDeviceLocalStore()
    const dek = crypto.getRandomValues(new Uint8Array(32))
    let locked = false
    const list = store.listSigningKeys.bind(store)
    store.listSigningKeys = async () => {
      locked = true
      dek.fill(0)
      return list()
    }
    await expect(prepareDeviceSigner(
      new VaultSignerHolder(),
      store,
      dek,
      DEVICE_A,
      () => !locked,
    )).rejects.toThrow('SUPERSEDED')
    expect(store.signingKeys).toEqual([])
    expect(store.unlockState).toBeUndefined()
  })

  it('refuses an all-zero DEK before any durable write', async () => {
    const store = new MemoryDeviceLocalStore()
    await expect(prepareDeviceSigner(
      new VaultSignerHolder(),
      store,
      new Uint8Array(32),
      DEVICE_A,
    )).rejects.toThrow('DEK_INVALID')
    expect(store.signingKeys).toEqual([])
    expect(store.unlockState).toBeUndefined()
  })

  it('does not reopen after the lock lifecycle supersedes activation', async () => {
    const holder = new VaultSignerHolder()
    const store = new MemoryDeviceLocalStore()
    await expect(prepareDeviceSigner(
      holder,
      store,
      crypto.getRandomValues(new Uint8Array(32)),
      DEVICE_A,
      () => false,
    )).rejects.toThrow('SUPERSEDED')
    expect(holder.unlocked).toBe(false)
    expect(store.signingKeys).toEqual([])
    expect(store.unlockState).toBeUndefined()
  })

  it('projects a verified Ed25519 SPKI-44 public key to strict raw32 without private material', async () => {
    const pair = await crypto.subtle.generateKey({ name: 'Ed25519' }, true, ['sign', 'verify'])
    const spki = new Uint8Array(await crypto.subtle.exportKey('spki', pair.publicKey))
    const raw = new Uint8Array(await crypto.subtle.exportKey('raw', pair.publicKey))
    expect(spki.byteLength).toBe(44)
    expect(raw.byteLength).toBe(32)
    const projected = projectVerifiedEd25519Raw32(toBase64Url(spki))
    expect(fromBase64Url(projected)).toEqual(raw)
    expect(projected).toBe(toBase64Url(raw))

    const store = new MemoryDeviceLocalStore()
    const prepared = await prepareDeviceSigner(
      new VaultSignerHolder(),
      store,
      crypto.getRandomValues(new Uint8Array(32)),
      DEVICE_A,
    )
    const fromRecord = projectVerifiedEd25519Raw32(prepared.publicKeyBase64Url)
    expect(fromBase64Url(fromRecord).byteLength).toBe(32)
    expect(() => projectVerifiedEd25519Raw32(toBase64Url(raw))).toThrow('DEVICE_SIGNING_KEY_INVALID')
    const tampered = new Uint8Array(spki)
    tampered[6] ^= 0xff
    expect(() => projectVerifiedEd25519Raw32(toBase64Url(tampered))).toThrow('DEVICE_SIGNING_KEY_SPKI_INVALID')
  })

  it('rotates only through an explicit local CAS and advances generation and unlock epoch', async () => {
    const store = new MemoryDeviceLocalStore()
    const holder = new VaultSignerHolder()
    const dek = crypto.getRandomValues(new Uint8Array(32))
    const first = await prepareDeviceSigner(holder, store, dek, DEVICE_A)
    const rotated = await rotateDeviceSigner(holder, store, dek, first, 2)

    expect(rotated).toMatchObject({ deviceId: DEVICE_A, keyGeneration: 2, unlockEpoch: 2 })
    expect(rotated.signingKeyId).not.toBe(first.signingKeyId)
    expect(rotated.publicKeyBase64Url).not.toBe(first.publicKeyBase64Url)
    expect(store.signingKeys).toHaveLength(1)
    expect(store.signingKeys[0]).toMatchObject({
      signing_key_id: rotated.signingKeyId,
      key_generation: 2,
      public_key_base64url: rotated.publicKeyBase64Url,
    })
    expect(store.unlockState).toMatchObject({ last_unlock_epoch: 2, revision: 2 })
    expect(holder.epoch).toBe(2)
  })
})
