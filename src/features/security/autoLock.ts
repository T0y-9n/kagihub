import type { VaultSession } from '../../storage/vaultPersistence'
import { clearVaultSession } from '../../storage/vaultPersistence'
import type { VaultSignerHolder } from '../../core/deviceIdentity'

export const AUTO_LOCK_OPTIONS = [1, 5, 15, 30] as const
export type AutoLockMinutes = (typeof AUTO_LOCK_OPTIONS)[number]

const STORAGE_KEY = 'key-vault:auto-lock-minutes'

export function isAutoLockMinutes(value: unknown): value is AutoLockMinutes {
  return typeof value === 'number' && AUTO_LOCK_OPTIONS.includes(value as AutoLockMinutes)
}

export function readAutoLockMinutes(storage: Pick<Storage, 'getItem'> = localStorage): AutoLockMinutes {
  const value = Number(storage.getItem(STORAGE_KEY))
  return isAutoLockMinutes(value) ? value : 5
}

export function saveAutoLockMinutes(value: AutoLockMinutes, storage: Pick<Storage, 'setItem'> = localStorage): void {
  storage.setItem(STORAGE_KEY, String(value))
}

export function isAutoLockDue(lastActivityAt: number, now: number, minutes: AutoLockMinutes): boolean {
  return now - lastActivityAt >= minutes * 60_000
}

/**
 * How long the vault may stay open past its deadline while a local app waits for approval.
 * A request lives about two minutes, so three covers one that arrived just as the deadline
 * struck. The cap is what keeps this from becoming "unlocked as long as something asks".
 */
export const AUTO_LOCK_DEFER_CAP_MS = 3 * 60_000

export interface AutoLockDecision {
  /** Lock now. */
  lock: boolean
  /** When the deferral started, to be passed back on the next check; `null` once it ends. */
  deferredSince: number | null
}

/**
 * Locking in the middle of an approval is the same interruption as locking too early: the
 * person is at the desk, answering a question the vault itself raised. Idle time alone cannot
 * see that, so a waiting request holds the deadline open -- but only up to the cap.
 */
export function autoLockDeferral(
  waiting: number,
  deferredSince: number | null,
  now: number,
  capMs: number = AUTO_LOCK_DEFER_CAP_MS,
): AutoLockDecision {
  if (waiting <= 0) return { lock: true, deferredSince: null }
  const since = deferredSince ?? now
  if (now - since >= capMs) return { lock: true, deferredSince: null }
  return { lock: false, deferredSince: since }
}

export interface AutoLockActivityClock {
  mark(now?: number): void
  isDue(minutes: AutoLockMinutes, now?: number): boolean
}

export function createAutoLockActivityClock(initialAt = Date.now()): AutoLockActivityClock {
  let lastActivityAt = initialAt
  return {
    mark(now = Date.now()) { lastActivityAt = now },
    isDue(minutes, now = Date.now()) { return isAutoLockDue(lastActivityAt, now, minutes) },
  }
}

export function zeroizeVaultForLock(session: VaultSession | null): void {
  clearVaultSession(session)
}

export function applyVaultWindowLock(session: VaultSession | null, lockExtension: () => void): void {
  zeroizeVaultForLock(session)
  lockExtension()
}

export function stopVaultSigning(
  signer: VaultSignerHolder,
  stopSigningPump: () => Promise<void> | void,
): Promise<void> {
  try {
    return Promise.resolve(stopSigningPump())
  } catch (error) {
    return Promise.reject(error)
  } finally {
    signer.clear()
  }
}

export function applyVaultLock(
  session: VaultSession | null,
  signer: VaultSignerHolder,
  stopSigningPump: () => Promise<void> | void,
  lockExtension: () => void,
): Promise<void> {
  const pumpStopped = stopVaultSigning(signer, stopSigningPump)
  applyVaultWindowLock(session, lockExtension)
  return pumpStopped
}
