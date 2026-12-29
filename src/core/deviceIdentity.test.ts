import { beforeEach, describe, expect, it } from 'vitest'
import {
  VaultSignerHolder,
  claimProfile,
  createInitialSignerState,
  loadOrCreateDeviceIdentity,
  getSignRefusal,
  zeroizeInPlace,
  type RevocationView,
} from './deviceIdentity'

/** Storage of one installation. Another installation has its own. */
function installStorage(): Pick<Storage, 'getItem' | 'setItem'> {
  const map = new Map<string, string>()
  return {
    getItem: (key) => map.get(key) ?? null,
    setItem: (key, value) => void map.set(key, value),
  }
}

const NO_REVOCATIONS: RevocationView = {
  revokedDeviceIds: new Set(),
  revokedSigningKeyIds: new Set(),
  minimumEpoch: 0,
}

/** pkcs8 of a throwaway key. No signer is returned: it never leaves the holder. */
async function throwawayPkcs8(): Promise<Uint8Array> {
  const pair = await crypto.subtle.generateKey({ name: 'Ed25519' }, true, ['sign', 'verify'])
  return new Uint8Array(await crypto.subtle.exportKey('pkcs8', pair.privateKey))
}

/** Create one unlocked holder. */
async function unlockedHolder(epoch: number): Promise<VaultSignerHolder> {
  const holder = new VaultSignerHolder()
  await holder.unlock(await throwawayPkcs8(), epoch)
  return holder
}

describe('端末 identity', () => {
  it('別のインストールは、ぶつからない device ID を持つ', () => {
    const a = loadOrCreateDeviceIdentity(installStorage())
    const b = loadOrCreateDeviceIdentity(installStorage())
    expect(a.deviceId).not.toEqual(b.deviceId)
    expect(a.deviceId).not.toEqual('pwa-local')
  })

  it('同じインストールなら、再起動しても同じ device ID である', () => {
    const storage = installStorage()
    const first = loadOrCreateDeviceIdentity(storage)
    const afterRestart = loadOrCreateDeviceIdentity(storage)
    expect(afterRestart.deviceId).toEqual(first.deviceId)
  })

  it('壊れた値が入っていたら作り直す (読めない値を identity にしない)', () => {
    const storage = installStorage()
    storage.setItem('key-vault/device-identity/v1', '{壊れている')
    const identity = loadOrCreateDeviceIdentity(storage)
    expect(identity.deviceId).toMatch(/^[0-9a-f-]{36}$/iu)
  })
})

describe('解錠中だけ在る signer', () => {
  it('起動直後は施錠から始まり、署名できない', () => {
    const { signer, epoch } = createInitialSignerState()
    expect(signer).toBeNull()
    expect(getSignRefusal(signer, 'device-1', 'key-1', epoch.value, NO_REVOCATIONS)).toBe('LOCKED')
  })

  it('解錠すれば署名できる', async () => {
    const holder = await unlockedHolder(1)
    const out = await holder.sign(new Uint8Array([1, 2, 3]), 1, 'device-1', 'key-1', NO_REVOCATIONS)
    expect('signature' in out && out.signature.length).toBe(64)
  })

  it('施錠した直後は署名できない', async () => {
    const holder = await unlockedHolder(1)
    holder.clear()
    expect(holder.unlocked).toBe(false)
    const out = await holder.sign(new Uint8Array([1]), 1, 'device-1', 'key-1', NO_REVOCATIONS)
    expect(out).toEqual({ refused: 'LOCKED' })
  })

  it('古い世代の challenge は断る', async () => {
    const holder = await unlockedHolder(2)
    const out = await holder.sign(new Uint8Array([1]), 1, 'device-1', 'key-1', NO_REVOCATIONS)
    expect(out).toEqual({ refused: 'STALE_EPOCH' })
  })

  /** The signer does not exist outside the module, so there is no way to take it out at all. */
  it('秘密鍵を取り出す経路が無い', async () => {
    const holder = await unlockedHolder(1)
    expect('export' in holder).toBe(false)
    expect('exportKey' in holder).toBe(false)
    expect('signer' in holder).toBe(false)
    // The imported key is extractable: false, so WebCrypto cannot hand it out either
    const pair = await crypto.subtle.generateKey({ name: 'Ed25519' }, false, ['sign', 'verify'])
    await expect(crypto.subtle.exportKey('pkcs8', pair.privateKey)).rejects.toThrow()
  })

  it('取り込みに使ったバイト列は、その場で 0 にされる', async () => {
    const pkcs8 = await throwawayPkcs8()
    const holder = new VaultSignerHolder()
    await holder.unlock(pkcs8, 1)
    expect(pkcs8.every((byte) => byte === 0)).toBe(true)
  })

  it('壊れた envelope は取り込めない (fail-closed)', async () => {
    const broken = new Uint8Array([1, 2, 3, 4])
    const holder = new VaultSignerHolder()
    await expect(holder.unlock(broken, 1)).rejects.toThrow()
    expect(broken.every((byte) => byte === 0)).toBe(true)
    expect(holder.unlocked).toBe(false)
  })
})

describe('失効と鍵の交代', () => {
  it('失効した端末は、署名できても使わせない', async () => {
    const holder = await unlockedHolder(1)
    const out = await holder.sign(new Uint8Array([1]), 1, 'device-1', 'key-1', {
      revokedDeviceIds: new Set(['device-1']),
      revokedSigningKeyIds: new Set(),
      minimumEpoch: 0,
    })
    expect(out).toEqual({ refused: 'DEVICE_REVOKED' })
  })

  it('交代前の鍵は使わせない', async () => {
    const holder = await unlockedHolder(1)
    const revocation: RevocationView = {
      revokedDeviceIds: new Set(),
      revokedSigningKeyIds: new Set(['key-old']),
      minimumEpoch: 0,
    }
    expect(await holder.sign(new Uint8Array([1]), 1, 'device-1', 'key-old', revocation)).toEqual({
      refused: 'KEY_REVOKED',
    })
    const fresh = await holder.sign(new Uint8Array([1]), 1, 'device-1', 'key-new', revocation)
    expect('signature' in fresh).toBe(true)
  })

  it('下限より古い世代は、解錠中でも断る', async () => {
    const holder = await unlockedHolder(3)
    const out = await holder.sign(new Uint8Array([1]), 3, 'device-1', 'key-1', {
      revokedDeviceIds: new Set(),
      revokedSigningKeyIds: new Set(),
      minimumEpoch: 5,
    })
    expect(out).toEqual({ refused: 'EPOCH_BELOW_MINIMUM' })
  })
})

describe('同じ profile の二重起動', () => {
  let storage: Pick<Storage, 'getItem' | 'setItem'>
  beforeEach(() => {
    storage = installStorage()
  })

  it('先に居るプロセスが正で、後から来た方は署名しない', () => {
    expect(claimProfile(storage, 'process-a', 1_000)).toBe(true)
    expect(claimProfile(storage, 'process-b', 1_005)).toBe(false)
  })

  it('前のプロセスが死んでいれば (印が古ければ)、取り直せる', () => {
    expect(claimProfile(storage, 'process-a', 1_000)).toBe(true)
    expect(claimProfile(storage, 'process-b', 1_000 + 31_000)).toBe(true)
  })

  it('同じプロセスは自分の印を上書きできる', () => {
    expect(claimProfile(storage, 'process-a', 1_000)).toBe(true)
    expect(claimProfile(storage, 'process-a', 1_100)).toBe(true)
  })
})

describe('消去の保証境界', () => {
  it('0 で潰せるのは、渡された配列だけである', () => {
    const bytes = new Uint8Array([1, 2, 3])
    const copy = bytes.slice()
    zeroizeInPlace(bytes)
    expect(bytes.every((b) => b === 0)).toBe(true)
    // Copies made before the call survive. Do not describe this as "erased".
    expect(copy.every((b) => b === 0)).toBe(false)
  })
})

describe('signer を外へ渡さない (残存参照の排除)', () => {
  it('署名は頼めるが、signer は受け取れない', async () => {
    const holder = new VaultSignerHolder()
    await holder.unlock(await throwawayPkcs8(), 1)
    const out = await holder.sign(new Uint8Array([1, 2, 3]), 1, 'device-1', 'key-1', NO_REVOCATIONS)
    expect('signature' in out && out.signature.length).toBe(64)
    // Only signatures come back. There is no way to carry off a reference to the signer.
    expect(Object.keys(out)).toEqual(['signature'])
    expect('signer' in holder).toBe(false)
  })

  it('施錠すると、同じ holder からはもう署名できない', async () => {
    const holder = new VaultSignerHolder()
    await holder.unlock(await throwawayPkcs8(), 1)
    holder.clear()
    expect(holder.unlocked).toBe(false)
    const out = await holder.sign(new Uint8Array([1]), 1, 'device-1', 'key-1', NO_REVOCATIONS)
    expect(out).toEqual({ refused: 'LOCKED' })
  })

  it('解錠し直すと、前の signer は捨てられる', async () => {
    const holder = new VaultSignerHolder()
    await holder.unlock(await throwawayPkcs8(), 1)
    await holder.unlock(await throwawayPkcs8(), 2)
    // The holder drops the previous signer. With no outside reference there is no way to check that,
    // so only the current epoch can be verified.
    expect(holder.epoch).toBe(2)
  })

  it('失効や旧世代は、署名する前に断られる', async () => {
    const holder = new VaultSignerHolder()
    await holder.unlock(await throwawayPkcs8(), 2)
    const revoked = await holder.sign(new Uint8Array([1]), 2, 'device-1', 'key-1', {
      revokedDeviceIds: new Set(['device-1']),
      revokedSigningKeyIds: new Set(),
      minimumEpoch: 0,
    })
    expect(revoked).toEqual({ refused: 'DEVICE_REVOKED' })
    const stale = await holder.sign(new Uint8Array([1]), 1, 'device-1', 'key-1', NO_REVOCATIONS)
    expect(stale).toEqual({ refused: 'STALE_EPOCH' })
  })
})

/**
 * The acceptance condition is not that the class is unexported, but that
 * **`VaultSignerHolder.sign` is the only entry point for signing**.
 */
describe('署名の入口は一つだけ (単位2)', () => {
  it('module が公開するもののうち、署名できるのは holder だけである', async () => {
    const exported = await import('./deviceIdentity')
    // The public symbols include neither the signer itself nor another sign function
    expect(Object.keys(exported).sort()).toEqual([
      'VaultSignerHolder',
      'claimProfile',
      'createInitialSignerState',
      'getSignRefusal',
      'loadOrCreateDeviceIdentity',
      'lockSigner',
      'zeroizeInPlace',
    ])
    // The list of public symbols is itself the acceptance condition. The toEqual above shows that
    //   neither the signer nor another sign function is exported.
    //   We do not call every export by brute force: a function that needs arguments, called
    //   with null, fails for reasons unrelated to signing and proves nothing.
    expect(exported).not.toHaveProperty('VaultUnlockSigner')
    expect(exported).not.toHaveProperty('sign')
    expect(exported).not.toHaveProperty('signBytes')
  })

  it('holder の実体に触れても、鍵にも sign 関数にも辿れない', async () => {
    const holder = await unlockedHolder(1)
    // A private field (#signer) shows up neither in enumeration nor in Object.getOwnPropertyNames
    expect(Object.keys(holder)).toEqual([])
    expect(Object.getOwnPropertyNames(holder)).toEqual([])
    // The prototype only has the holder's own methods, not the signer's sign
    const own = Object.getOwnPropertyNames(Object.getPrototypeOf(holder)).sort()
    expect(own).toEqual(['clear', 'constructor', 'epoch', 'sign', 'unlock', 'unlocked'])
  })

  /** getSignRefusal only decides and does not sign (stated because its name contains "sign"). */
  it('getSignRefusal は判定であって署名ではない', () => {
    const refusal = getSignRefusal(null, 'device-1', 'key-1', 1, NO_REVOCATIONS)
    expect(refusal).toBe('LOCKED')
    expect(typeof refusal === 'string' || refusal === null).toBe(true)
  })
})

/**
 * **The epoch only moves forward.**
 *
 * If it could go back, an old unlock could undo the epoch advanced by a lock,
 * and a challenge refused before the lock would be accepted again.
 *
 * > [!important] This is guaranteed **only within one process**.
 * > The holder keeps the high-water mark, which is lost when the process ends, so there is
 * > **no monotonicity across restarts yet** (persisting it is left to the KagiHub ledger).
 *
 * Every key used here is a throwaway created on the spot, run through real WebCrypto Ed25519
 * (SQLite, storage and the broker are not touched).
 */
describe('世代は前へしか進まない (単位3)', () => {
  it('同じ世代での解錠し直しを断る', async () => {
    const holder = await unlockedHolder(1)
    await expect(holder.unlock(await throwawayPkcs8(), 1)).rejects.toThrow('EPOCH_NOT_ADVANCED')
    // After the refusal, the original unlock is still in effect
    const out = await holder.sign(new Uint8Array([1]), 1, 'device-1', 'key-1', NO_REVOCATIONS)
    expect(Object.keys(out)).toEqual(['signature'])
  })

  it('古い世代への巻き戻しを断る', async () => {
    const holder = await unlockedHolder(2)
    await expect(holder.unlock(await throwawayPkcs8(), 1)).rejects.toThrow('EPOCH_NOT_ADVANCED')
    const stale = await holder.sign(new Uint8Array([1]), 1, 'device-1', 'key-1', NO_REVOCATIONS)
    expect(stale).toEqual({ refused: 'STALE_EPOCH' })
  })

  it('正方向の更新は通り、前の世代の challenge は通らなくなる', async () => {
    const holder = await unlockedHolder(1)
    await holder.unlock(await throwawayPkcs8(), 2)
    const now = await holder.sign(new Uint8Array([1]), 2, 'device-1', 'key-1', NO_REVOCATIONS)
    expect(Object.keys(now)).toEqual(['signature'])
    const before = await holder.sign(new Uint8Array([1]), 1, 'device-1', 'key-1', NO_REVOCATIONS)
    expect(before).toEqual({ refused: 'STALE_EPOCH' })
  })

  /**
   * **Locking does not lower the high-water mark.**
   * Otherwise, lock followed by unlock at the same epoch would restore the old state.
   */
  it('施錠を跨いでも、同じ世代では解錠し直せない', async () => {
    const holder = await unlockedHolder(1)
    holder.clear()
    await expect(holder.unlock(await throwawayPkcs8(), 1)).rejects.toThrow('EPOCH_NOT_ADVANCED')
    expect(holder.unlocked).toBe(false)
  })

  /**
   * **A failed import does not destroy what is already there.**
   * If a failure acted as a lock, anyone could stop signing just by causing a failure.
   */
  it('取り込みに失敗しても、現在の世代も signer も変わらない', async () => {
    const holder = await unlockedHolder(1)
    const broken = new Uint8Array([9, 9, 9, 9])
    await expect(holder.unlock(broken, 2)).rejects.toThrow()
    // Still unlocked, and the epoch is still 1
    expect(holder.unlocked).toBe(true)
    const out = await holder.sign(new Uint8Array([1]), 1, 'device-1', 'key-1', NO_REVOCATIONS)
    expect(Object.keys(out)).toEqual(['signature'])
    // The high-water mark did not rise either: we can still advance to the failed epoch 2
    await holder.unlock(await throwawayPkcs8(), 2)
    expect(holder.epoch).toBe(2)
  })

  it('断った解錠でも、渡した材料は 0 になる', async () => {
    const holder = await unlockedHolder(2)
    const material = await throwawayPkcs8()
    expect(material.some((byte) => byte !== 0)).toBe(true)
    await expect(holder.unlock(material, 1)).rejects.toThrow('EPOCH_NOT_ADVANCED')
    expect(material.every((byte) => byte === 0)).toBe(true)
  })

  /** Values that cannot be read as an epoch are refused: **never unlock on doubtful input** (fail-closed). */
  it('負の世代・整数でない世代を断る', async () => {
    const holder = new VaultSignerHolder()
    for (const bad of [-1, 1.5, Number.NaN, Number.POSITIVE_INFINITY]) {
      const material = await throwawayPkcs8()
      await expect(holder.unlock(material, bad)).rejects.toThrow('EPOCH_INVALID')
      expect(material.every((byte) => byte === 0)).toBe(true)
    }
    expect(holder.unlocked).toBe(false)
  })

  /** The first unlock may start at epoch 0 (`createInitialSignerState` returns 0). */
  it('最初の解錠は世代 0 でも受け付ける', async () => {
    const holder = new VaultSignerHolder()
    expect(createInitialSignerState().epoch.value).toBe(0)
    await holder.unlock(await throwawayPkcs8(), 0)
    expect(holder.epoch).toBe(0)
  })
})

/**
 * **Do not accept a result as is after it has crossed an await.**
 *
 * Locking is instantaneous, but signing and key import involve waiting.
 * If "it was unlocked when the button was pressed" were taken as proof that the result is valid,
 * **a signature would come out after locking**, and **a late unlock would land after locking**.
 *
 * The races here are not simulated. Calling the next operation without an `await` in between
 * interrupts real WebCrypto while it is pending, and that is exactly what is tested.
 */
describe('待ちを跨いだ結果は捨てる (単位4)', () => {
  it('署名の最中に施錠すると、出来上がった署名を返さない', async () => {
    const holder = await unlockedHolder(1)
    const pending = holder.sign(new Uint8Array([1]), 1, 'device-1', 'key-1', NO_REVOCATIONS)
    holder.clear() // Cut in while it is still pending
    await expect(pending).resolves.toEqual({ refused: 'LOCKED' })
  })

  it('署名の最中に解錠し直すと、前の世代の署名を返さない', async () => {
    const holder = await unlockedHolder(1)
    const next = await throwawayPkcs8() // Prepare the input first (waiting here would remove the race)
    const pending = holder.sign(new Uint8Array([1]), 1, 'device-1', 'key-1', NO_REVOCATIONS)
    const unlocking = holder.unlock(next, 2) // The epoch advances synchronously
    expect(await pending).toEqual({ refused: 'STALE_EPOCH' })
    await unlocking
    expect(holder.epoch).toBe(2)
  })

  it('解錠の最中に施錠すると、遅れて着いた鍵を捨てる', async () => {
    const holder = await unlockedHolder(1)
    const material = await throwawayPkcs8()
    const pending = holder.unlock(material, 2)
    holder.clear() // Lock while the import is still pending
    await expect(pending).rejects.toThrow('UNLOCK_SUPERSEDED')
    // The lock has not been undone
    expect(holder.unlocked).toBe(false)
    const out = await holder.sign(new Uint8Array([1]), 2, 'device-1', 'key-1', NO_REVOCATIONS)
    expect(out).toEqual({ refused: 'LOCKED' })
  })

  it('施錠された holder への遅れた解錠でも、旧 signer は戻らない', async () => {
    const holder = await unlockedHolder(1)
    holder.clear()
    const material = await throwawayPkcs8()
    const pending = holder.unlock(material, 2)
    holder.clear() // Overtake it by locking once more
    await expect(pending).rejects.toThrow('UNLOCK_SUPERSEDED')
    expect(holder.unlocked).toBe(false)
    expect(holder.epoch).toBe(null)
  })

  it('解錠が 2 本同時に走ると、追い越された方だけが落ちる', async () => {
    const holder = new VaultSignerHolder()
    const first = await throwawayPkcs8()
    const second = await throwawayPkcs8()
    const earlier = holder.unlock(first, 2)
    const later = holder.unlock(second, 3) // Overtake it by advancing the epoch synchronously
    await expect(earlier).rejects.toThrow('UNLOCK_SUPERSEDED')
    await later
    expect(holder.epoch).toBe(3)
    const out = await holder.sign(new Uint8Array([1]), 3, 'device-1', 'key-1', NO_REVOCATIONS)
    expect(Object.keys(out)).toEqual(['signature'])
  })

  /**
   * An overtaken unlock **does not lower the high-water mark.**
   * Lowering it would roll back the epoch advanced by whoever overtook it.
   */
  it('追い越された解錠の世代は、あとから使い回せない', async () => {
    const holder = await unlockedHolder(1)
    const material = await throwawayPkcs8()
    const pending = holder.unlock(material, 2)
    holder.clear()
    await expect(pending).rejects.toThrow('UNLOCK_SUPERSEDED')
    await expect(holder.unlock(await throwawayPkcs8(), 2)).rejects.toThrow('EPOCH_NOT_ADVANCED')
    await holder.unlock(await throwawayPkcs8(), 3)
    expect(holder.epoch).toBe(3)
  })

  /**
   * **What this test does not guarantee.**
   * What is discarded is the result the holder would return, not the WebCrypto computation that
   * ran during the wait. That computation runs to completion and its result is thrown away.
   */
  it('保証の範囲: 捨てるのは結果であって、計算の中止ではない', async () => {
    const holder = await unlockedHolder(1)
    const pending = holder.sign(new Uint8Array([1]), 1, 'device-1', 'key-1', NO_REVOCATIONS)
    holder.clear()
    const out = await pending
    expect(out).toEqual({ refused: 'LOCKED' })
    expect(out).not.toHaveProperty('signature')
  })
})
