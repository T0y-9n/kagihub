// Applies the device's lock setting to screen lock, suspend and wake notifications.

/** Event the desktop emits; the payload is "locked", "suspending" or "resumed". */
export const OS_LOCK_EVENT = 'os-session-lock'
export const OS_SUSPEND_EVENT = 'os-session-suspending'

const STORAGE_KEY = 'key-vault:lock-with-computer'

/** On by default: a vault left open behind a locked screen is the case this guards. */
export function readLockWithComputer(storage: Pick<Storage, 'getItem'> = localStorage): boolean {
  return storage.getItem(STORAGE_KEY) !== 'off'
}

export function saveLockWithComputer(value: boolean, storage: Pick<Storage, 'setItem'> = localStorage): void {
  storage.setItem(STORAGE_KEY, value ? 'on' : 'off')
}

export function shouldLockForOsSignal(reason: unknown, enabled: boolean): boolean {
  return enabled && isOsLockSignal(reason)
}

function isOsLockSignal(reason: unknown): boolean {
  return reason === 'locked' || reason === 'suspending' || reason === 'resumed'
}

export function respondToOsLock(reason: unknown, lockWithComputer: boolean, lockVault: () => void, stopSigning: () => void): void {
  if (!isOsLockSignal(reason)) return
  if (lockWithComputer) lockVault()
  else stopSigning()
}

export function respondToSuspend(
  hasSession: boolean, enabled: boolean, lock: () => void, acknowledge: () => void,
): void {
  if (hasSession && shouldLockForOsSignal('suspending', enabled)) lock()
  acknowledge()
}
