// ---- Device identity, and the signer that exists only while unlocked ----
//
// Spec: UnlockAttestationV1.
//
// Why there is no shared id such as `pwa-local`
//   If every device used the same id, **we could not tell later which device delivered something**.
//   Revocation could not stop just one device either: it would be all or nothing.
//
// Where the private key lives
//   The authoritative copy is in a device-only IndexedDB partition, kept apart from sync, backup and
//   paired transfer, and encrypted with a wrap key derived from the personal DEK. Only while unlocked
//   is it imported into the signer with `crypto.subtle.importKey(..., extractable = false)`.
//   **There is no export path.** WebCrypto itself rejects `exportKey` (observed: InvalidAccessException).
//
// > [!warning] Do not report that dropping a reference "erased" anything
//   Locking drops the signer reference, and the temporary bytes used for import are zeroed right away.
//   **But physical erasure cannot be proven under JavaScript GC.**
//   All we can guarantee is that **no reference reachable by us remains**; remnants may stay on the
//   heap. **Do not conflate the two when reporting.**

import { isIdentityUuid } from './identityUuid'
import { t } from '../i18n/translate.ts'

/** Per-device identity. **Contains no secrets.** */
export interface DeviceIdentity {
  /** UUID created per installation. No shared value such as `pwa-local` is used. */
  deviceId: string
  /** A name for people to tell devices apart. Not an identifier. */
  deviceName: string
  createdAt: string
}

/** Epoch that advances on every lock. **Challenges from an older epoch are not accepted.** */
export interface UnlockEpoch {
  value: number
}

const DEVICE_KEY = 'key-vault/device-identity/v1'

/**
 * Read this installation's identity, creating it once on first run.
 *
 * `crypto.randomUUID` gives 122 random bits, so **in practice two installations never collide**.
 * It is not built from a counter or a machine name because those **can be identical on different
 * devices** (same model name, same default host name).
 */
export function loadOrCreateDeviceIdentity(
  storage: Pick<Storage, 'getItem' | 'setItem'>,
  now: () => string = () => new Date().toISOString(),
): DeviceIdentity {
  const raw = storage.getItem(DEVICE_KEY)
  if (raw) {
    try {
      const parsed = JSON.parse(raw) as Partial<DeviceIdentity>
      if (isIdentityUuid(parsed.deviceId)) {
        return {
          deviceId: parsed.deviceId,
          deviceName: typeof parsed.deviceName === 'string' ? parsed.deviceName : t('この端末'),
          createdAt: typeof parsed.createdAt === 'string' ? parsed.createdAt : now(),
        }
      }
    } catch {
      // Recreate it if it is corrupt. **Never use an unreadable value as the identity.**
    }
  }
  const identity: DeviceIdentity = {
    deviceId: crypto.randomUUID(),
    deviceName: t('この端末'),
    createdAt: now(),
  }
  storage.setItem(DEVICE_KEY, JSON.stringify(identity))
  return identity
}

/**
 * The signer that exists only while the vault is unlocked.
 *
 * **It does not hold the key value.** It only holds a `CryptoKey` handle, and that key is
 * `extractable: false`, so the value cannot be read out.
 */
class VaultUnlockSigner {
  #key: CryptoKey | null
  #epoch: number

  private constructor(key: CryptoKey, epoch: number) {
    this.#key = key
    this.#epoch = epoch
  }

  /**
   * Import the private key held in the vault envelope, for this unlock only.
   *
   * The caller decrypts the `pkcs8` bytes from the device-only record with the personal DEK and
   * passes them in. **They are zeroed right after import** (`zeroizeInPlace`). This is done here
   * rather than left to the caller, so it cannot be forgotten.
   */
  static async importForUnlock(pkcs8: Uint8Array, epoch: number): Promise<VaultUnlockSigner> {
    try {
      const key = await crypto.subtle.importKey(
        'pkcs8',
        pkcs8 as BufferSource,
        { name: 'Ed25519' },
        false, // extractable = false: **no export path**
        ['sign'],
      )
      return new VaultUnlockSigner(key, epoch)
    } finally {
      zeroizeInPlace(pkcs8)
    }
  }

  get epoch(): number {
    return this.#epoch
  }

  get usable(): boolean {
    return this.#key !== null
  }

  /**
   * Sign canonical bytes for a challenge issued in this epoch.
   *
   * **Challenges from an older epoch are not signed.** If a request spanning a lock got through,
   * it would act with the authority of the earlier unlock although the vault had been locked.
   */
  async sign(bytes: Uint8Array, challengeEpoch: number): Promise<Uint8Array> {
    if (this.#key === null) throw new Error('LOCKED')
    if (challengeEpoch !== this.#epoch) throw new Error('STALE_EPOCH')
    const signature = await crypto.subtle.sign({ name: 'Ed25519' }, this.#key, bytes as BufferSource)
    return new Uint8Array(signature)
  }

  /**
   * Drop the signer on lock.
   *
   * > **Do not call this "erasing the key".** Only the reference is dropped; when, or whether,
   * > JavaScript GC really wipes the heap cannot be observed.
   * > All we can guarantee is that **this handle can no longer sign**.
   */
  destroy(): void {
    this.#key = null
  }
}

/**
 * Overwrite a mutable byte buffer with zeroes.
 *
 * **This does not mean the data is gone.** Any copy made before the call survives.
 * All we can say is that **this array no longer holds the key value**.
 */
export function zeroizeInPlace(bytes: Uint8Array): void {
  bytes.fill(0)
}

/** Lock: make the signer unusable and advance the epoch. **Keep this order**: advancing the epoch first
 * opens a brief window where a still usable signer can sign a challenge of the new epoch. */
export function lockSigner(signer: VaultUnlockSigner | null, epoch: UnlockEpoch): UnlockEpoch {
  signer?.destroy()
  return { value: epoch.value + 1 }
}

/**
 * The state a fresh process starts in.
 *
 * **It always starts locked** and never inherits a previous unlock. If it did,
 * merely restarting the device would be enough to sign.
 */
export function createInitialSignerState(): { signer: VaultUnlockSigner | null; epoch: UnlockEpoch } {
  return { signer: null, epoch: { value: 0 } }
}

/**
 * The one place a signer may live.
 *
 * **Leftover references are prevented by never creating them, not by cleaning up carefully.**
 * If a `VaultUnlockSigner` were handed to whoever wants to sign, locking could not reach every copy:
 * anyone still holding it could sign after the lock
 * (confirmed with a probe on a real WebView2: a remaining reference can still sign).
 *
 * So it is **never handed out; callers ask the holder** instead. One owner means one place to erase.
 * The guarantee comes from the signer's absence, not from an `if`.
 */
export class VaultSignerHolder {
  #signer: VaultUnlockSigner | null = null

  /**
   * The highest epoch this holder has ever accepted.
   *
   * **Locking does not lower it.** If it were cleared along with the signer, the vault could be
   * unlocked again at the same epoch, and challenges refused before the lock would pass again.
   * `-1` means "never unlocked yet", so that epoch 0 is accepted as the first unlock.
   */
  #highestEpoch = -1

  /**
   * The lock generation.
   *
   * **Advanced synchronously by one whenever a state-changing operation starts.**
   * Unlocking and signing both await, so "it was unlocked when we started" cannot justify a result.
   * Compare the generation before and after the await and **discard the result** if it differs.
   *
   * It is advanced **before** the await. Advancing it afterwards would miss operations that cut in
   * during the wait, which would protect nothing.
   */
  #generation = 0

  /**
   * Unlock: import the key inside the holder.
   *
   * **It does not accept a signer.** If it did, the caller could keep a reference that locking
   * never reaches. `pkcs8` is zeroed right afterwards, on success and on failure.
   *
   * **The epoch only moves forward.** Equal and older values are refused: allowing an equal value
   * would let an old unlock undo the epoch advanced by a lock.
   * `pkcs8` is zeroed on refusal too, so **the failure path leaves no key material behind**.
   *
   * **If something cuts in while the import is pending, the imported key is discarded.**
   * Otherwise a late unlock could land after a lock, **as if the lock had never happened**.
   */
  async unlock(pkcs8: Uint8Array, epoch: number): Promise<void> {
    if (!Number.isSafeInteger(epoch) || epoch < 0) {
      zeroizeInPlace(pkcs8)
      throw new Error('EPOCH_INVALID')
    }
    if (epoch <= this.#highestEpoch) {
      zeroizeInPlace(pkcs8)
      throw new Error('EPOCH_NOT_ADVANCED')
    }
    // Before awaiting, advance the generation and reserve its number.
    // Raise the high-water mark synchronously too. Otherwise two unlocks started together would
    // both pass the check (each sees that nobody has advanced it yet).
    const previousHighest = this.#highestEpoch
    const generation = (this.#generation += 1)
    this.#highestEpoch = epoch
    let signer: VaultUnlockSigner
    try {
      signer = await VaultUnlockSigner.importForUnlock(pkcs8, epoch)
    } catch (error) {
      // If only the import failed, **keep what is already there** and undo the reservation.
      // But not if someone advanced it during the wait (that would be a rollback).
      if (generation === this.#generation) this.#highestEpoch = previousHighest
      throw error
    }
    if (generation !== this.#generation) {
      // Overtaken by a lock or another unlock. **Discard the imported key here.**
      // Do not lower the high-water mark: that would roll back the overtaking operation's epoch.
      signer.destroy()
      throw new Error('UNLOCK_SUPERSEDED')
    }
    this.#signer?.destroy()
    this.#signer = signer
  }

  get unlocked(): boolean {
    return this.#signer?.usable === true
  }

  get epoch(): number | null {
    return this.#signer?.epoch ?? null
  }

  /**
   * Sign without ever handing the signer out.
   *
   * **Only the signature is returned.** The caller never receives the signer,
   * so it cannot hold on to it after a lock.
   */
  async sign(
    bytes: Uint8Array,
    challengeEpoch: number,
    deviceId: string,
    signingKeyId: string,
    revocation: RevocationView,
  ): Promise<{ signature: Uint8Array } | { refused: SignRefusal }> {
    const signer = this.#signer
    const refused = getSignRefusal(signer, deviceId, signingKeyId, challengeEpoch, revocation)
    if (refused) return { refused }
    // Once getSignRefusal has returned null, the signer is usable
    const generation = this.#generation
    const signature = await signer!.sign(bytes, challengeEpoch)
    if (generation !== this.#generation || this.#signer !== signer) {
      // **The signature was produced, but the authority for it is gone.**
      // Being unlocked when the request was made does not make the result valid.
      zeroizeInPlace(signature)
      return { refused: this.#signer === null ? 'LOCKED' : 'STALE_EPOCH' }
    }
    return { signature }
  }

  /**
   * Lock. **This is the only place where the signer is erased.**
   *
   * The generation is advanced to invalidate pending signing and unlock operations.
   * **Keep this order**: erase first, then advance.
   */
  clear(): void {
    this.#signer?.destroy()
    this.#signer = null
    this.#generation += 1
  }
}

/**
 * Revocation list for devices and signing keys. **Checked as of the time of use, not inside the
 * signature.**
 */
export interface RevocationView {
  revokedDeviceIds: ReadonlySet<string>
  revokedSigningKeyIds: ReadonlySet<string>
  /** Epochs below this are not accepted (raised on key rotation or forced logout). */
  minimumEpoch: number
}

export type SignRefusal =
  | 'LOCKED'
  | 'STALE_EPOCH'
  | 'DEVICE_REVOKED'
  | 'KEY_REVOKED'
  | 'EPOCH_BELOW_MINIMUM'

/**
 * Decide whether this signer may sign, before any signing happens.
 *
 * **Everything is fail-closed**: a single doubtful input is enough to refuse.
 * The revocation list does not mean "valid unless listed"; this passes **only when the caller can
 * supply the current list** (if it cannot, it must not call).
 */
export function getSignRefusal(
  signer: VaultUnlockSigner | null,
  deviceId: string,
  signingKeyId: string,
  challengeEpoch: number,
  revocation: RevocationView,
): SignRefusal | null {
  if (!signer || !signer.usable) return 'LOCKED'
  if (revocation.revokedDeviceIds.has(deviceId)) return 'DEVICE_REVOKED'
  if (revocation.revokedSigningKeyIds.has(signingKeyId)) return 'KEY_REVOKED'
  if (challengeEpoch < revocation.minimumEpoch) return 'EPOCH_BELOW_MINIMUM'
  if (challengeEpoch !== signer.epoch) return 'STALE_EPOCH'
  return null
}

/**
 * Claim this profile for one running process.
 *
 * If two processes opened the same profile, **one could sign while the user believes the other locked it**.
 * The one that was there first wins and the latecomer does not sign (**it does not evict**: otherwise
 * every launch would silently kill the previous window).
 *
 * @returns true if the claim succeeded. If not, this process runs read-only.
 */
export function claimProfile(
  storage: Pick<Storage, 'getItem' | 'setItem'>,
  processId: string,
  now: number,
  staleAfterMs = 30_000,
): boolean {
  const KEY = 'key-vault/profile-lock/v1'
  const raw = storage.getItem(KEY)
  if (raw) {
    try {
      const held = JSON.parse(raw) as { processId?: string; heartbeatAt?: number }
      const fresh = typeof held.heartbeatAt === 'number' && now - held.heartbeatAt < staleAfterMs
      if (fresh && held.processId !== processId) return false
    } catch {
      // Ignore a corrupt marker and claim again. **An unreadable marker must not lock the user out.**
    }
  }
  storage.setItem(KEY, JSON.stringify({ processId, heartbeatAt: now }))
  return true
}
