/**
 * Invariant: **the private signing key can be used only while unlocked.**
 *
 * The property to protect is pinned by tests before the implementation (test-first). If this breaks,
 * the premise of the vault fails even if everything else is correct.
 *
 * **Not touched**: the production vault, the server, mobile, or real credentials.
 * Every key used here is a throwaway created on the spot.
 */
import { describe, expect, it } from 'vitest'
import { VaultSignerHolder, type RevocationView } from './deviceIdentity'

const NO_REVOCATIONS: RevocationView = {
  revokedDeviceIds: new Set(),
  revokedSigningKeyIds: new Set(),
  minimumEpoch: 0,
}

/**
 * Create the pkcs8 of one throwaway key. In production the value is decrypted from the envelope.
 *
 * No signer is returned: **no signer exists outside the holder**.
 */
async function throwawayPkcs8(): Promise<Uint8Array> {
  const pair = await crypto.subtle.generateKey({ name: 'Ed25519' }, true, ['sign', 'verify'])
  return new Uint8Array(await crypto.subtle.exportKey('pkcs8', pair.privateKey))
}

describe('不変条件: 秘密鍵は解錠中しか使えない', () => {
  /**
   * Starts locked and **does not inherit a previous unlock.**
   * If it did, merely restarting the device would be enough to sign.
   */
  it('何も預けていない holder では署名できない', async () => {
    const holder = new VaultSignerHolder()
    expect(holder.unlocked).toBe(false)
    const out = await holder.sign(new Uint8Array([1]), 0, 'device-1', 'key-1', NO_REVOCATIONS)
    expect(out).toEqual({ refused: 'LOCKED' })
  })

  /**
   * After locking, signing fails **however many times you try**.
   * Check that it is not refused once and then allowed.
   */
  it('施錠後は、繰り返し試しても署名できない', async () => {
    const holder = new VaultSignerHolder()
    await holder.unlock(await throwawayPkcs8(), 1)
    holder.clear()
    for (let attempt = 0; attempt < 5; attempt += 1) {
      const out = await holder.sign(new Uint8Array([attempt]), 1, 'device-1', 'key-1', NO_REVOCATIONS)
      expect(out).toEqual({ refused: 'LOCKED' })
    }
  })

  /**
   * After a lock, signing fails **even for a challenge received before it**.
   * This prevents acting with the earlier unlock's authority after locking.
   */
  it('施錠を挟んだ challenge は、解錠し直しても通らない', async () => {
    const holder = new VaultSignerHolder()
    await holder.unlock(await throwawayPkcs8(), 1)
    holder.clear()
    await holder.unlock(await throwawayPkcs8(), 2) // Unlocking again advances the epoch
    const out = await holder.sign(new Uint8Array([1]), 1, 'device-1', 'key-1', NO_REVOCATIONS)
    expect(out).toEqual({ refused: 'STALE_EPOCH' })
  })

  /**
   * Callers can request a signature but **never receive the key itself.**
   * If they could, they could sign from that copy after the lock.
   */
  it('署名の戻り値に、鍵も signer も含まれない', async () => {
    const holder = new VaultSignerHolder()
    await holder.unlock(await throwawayPkcs8(), 1)
    const out = await holder.sign(new Uint8Array([1]), 1, 'device-1', 'key-1', NO_REVOCATIONS)
    expect(Object.keys(out)).toEqual(['signature'])
    const serialized = JSON.stringify(out)
    expect(serialized).not.toMatch(/privateKey|CryptoKey|pkcs8/i)
  })

  /**
   * Even when import fails, **the material passed in is not left behind.**
   * Check that the failure path is not a loophole.
   */
  it('取り込みに失敗した経路でも、材料は 0 になる', async () => {
    const broken = new Uint8Array([9, 9, 9, 9])
    const holder = new VaultSignerHolder()
    await expect(holder.unlock(broken, 1)).rejects.toThrow()
    expect(broken.every((byte) => byte === 0)).toBe(true)
  })

  /**
   * **What this test does not guarantee**, written down in the test itself.
   *
   * Whether JavaScript GC physically wiped the heap cannot be observed.
   * All that can be claimed here is that **this path cannot sign**.
   * A probe on a real WebView2 also confirmed that a remaining reference can still sign.
   */
  it('保証の範囲: 経路を塞ぐことと、物理消去は別である', async () => {
    const holder = new VaultSignerHolder()
    await holder.unlock(await throwawayPkcs8(), 1)
    holder.clear()
    const viaHolder = await holder.sign(new Uint8Array([1]), 1, 'device-1', 'key-1', NO_REVOCATIONS)
    expect(viaHolder).toEqual({ refused: 'LOCKED' })
    // No path holds the signer directly. It no longer leaves the holder, so a caller cannot even
    //   keep it and bypass clear.
    // This only confirms that the reference is unreachable, not that the data is gone from the heap.
  })
})
