import { describe, expect, it } from 'vitest'
import { OS_LOCK_EVENT, readLockWithComputer, respondToOsLock, respondToSuspend, saveLockWithComputer, shouldLockForOsSignal } from './osLock'

describe('locking the vault with the computer', () => {
  it('is on unless the person turned it off on this device', () => {
    expect(readLockWithComputer({ getItem: () => null })).toBe(true)
    expect(readLockWithComputer({ getItem: () => 'off' })).toBe(false)
    expect(readLockWithComputer({ getItem: () => 'on' })).toBe(true)
    expect(readLockWithComputer({ getItem: () => 'something else' })).toBe(true)
    let stored = ''
    saveLockWithComputer(false, { setItem: (_key, value) => { stored = value } })
    expect(stored).toBe('off')
    saveLockWithComputer(true, { setItem: (_key, value) => { stored = value } })
    expect(stored).toBe('on')
  })

  it('locks for a screen lock or a wake from sleep, and for nothing else', () => {
    expect(shouldLockForOsSignal('locked', true)).toBe(true)
    expect(shouldLockForOsSignal('resumed', true)).toBe(true)
    expect(shouldLockForOsSignal('locked', false)).toBe(false)
    expect(shouldLockForOsSignal('resumed', false)).toBe(false)
    expect(shouldLockForOsSignal('unlocked', true)).toBe(false)
    expect(shouldLockForOsSignal(undefined, true)).toBe(false)
  })

  it.each(['locked', 'suspending', 'resumed'])('ends signing on %s even with vault locking disabled', (signal) => {
    const locks: string[] = []
    respondToOsLock(signal, false, () => locks.push('all'), () => locks.push('signing'))
    expect(locks).toEqual(['signing'])
    respondToOsLock(signal, true, () => locks.push('all'), () => locks.push('signing'))
    expect(locks).toEqual(['signing', 'all'])
  })

  it('listens for the event name the desktop sends (src-tauri/src/os_session_lock.rs)', () => {
    expect(OS_LOCK_EVENT).toBe('os-session-lock')
  })

  it('locks when Windows announces it is about to suspend', () => {
    expect(shouldLockForOsSignal('suspending', true)).toBe(true)
    expect(shouldLockForOsSignal('suspending', false)).toBe(false)
  })

  it('acknowledges after locking, or immediately if locking is disabled', () => {
    const actions: string[] = []
    const lock = () => { actions.push('lock') }
    const acknowledge = () => { actions.push('ack') }
    respondToSuspend(true, true, lock, acknowledge)
    expect(actions.splice(0)).toEqual(['lock', 'ack'])
    respondToSuspend(true, false, lock, acknowledge)
    expect(actions).toEqual(['ack'])
  })
})
