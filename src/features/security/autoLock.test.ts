import { describe, expect, it } from 'vitest'
import type { VaultSession } from '../../storage/vaultPersistence'
import { VaultSignerHolder } from '../../core/deviceIdentity'
import { AUTO_LOCK_DEFER_CAP_MS, applyVaultLock, applyVaultWindowLock, autoLockDeferral, createAutoLockActivityClock, isAutoLockDue, readAutoLockMinutes, saveAutoLockMinutes, zeroizeVaultForLock } from './autoLock'

function sessionWithKeys(): VaultSession {
  const envelope = { wrappedKeys: [] } as unknown as VaultSession['shared']['envelope']
  return {
    identity: {
      organizationId: crypto.randomUUID(), userId: crypto.randomUUID(), ownerUserId: crypto.randomUUID(), role: 'member',
      spaceIds: { shared: crypto.randomUUID(), personal: crypto.randomUUID() },
    },
    shared: { dek: new Uint8Array([1, 2, 3]), envelope, revision: 1 },
    personal: { dek: new Uint8Array([4, 5, 6]), envelope, revision: 1 },
  }
}

describe('automatic lock policy', () => {
  it('defaults to five minutes and accepts only supported local values', () => {
    expect(readAutoLockMinutes({ getItem: () => null })).toBe(5)
    expect(readAutoLockMinutes({ getItem: () => '15' })).toBe(15)
    expect(readAutoLockMinutes({ getItem: () => '0' })).toBe(5)
    let stored = ''
    saveAutoLockMinutes(30, { setItem: (_key, value) => { stored = value } })
    expect(stored).toBe('30')
  })

  it('locks at the selected inactivity threshold', () => {
    expect(isAutoLockDue(1_000, 61_000, 1)).toBe(true)
    expect(isAutoLockDue(1_000, 60_999, 1)).toBe(false)
  })

  it('does not reset activity when a sync replaces the session object', () => {
    const clock = createAutoLockActivityClock(1_000)
    const sessionBeforeSync = sessionWithKeys()
    const sessionAfterSync = { ...sessionBeforeSync }
    expect(sessionAfterSync).not.toBe(sessionBeforeSync)
    expect(clock.isDue(5, 301_000)).toBe(true)
  })

  it('zeroizes both decrypted space keys through the shared lock boundary', () => {
    const session = sessionWithKeys()
    zeroizeVaultForLock(session)
    expect([...session.shared.dek]).toEqual([0, 0, 0])
    expect([...session.personal.dek]).toEqual([0, 0, 0])
  })

  it('discards vault keys on inactivity while the signing key stays usable', async () => {
    const pair = await crypto.subtle.generateKey({ name: 'Ed25519' }, true, ['sign', 'verify'])
    const holder = new VaultSignerHolder()
    await holder.unlock(new Uint8Array(await crypto.subtle.exportKey('pkcs8', pair.privateKey)), 1)
    const session = sessionWithKeys()
    let extensionLocked = false
    applyVaultWindowLock(session, () => { extensionLocked = true })
    expect([...session.shared.dek, ...session.personal.dek]).toEqual([0, 0, 0, 0, 0, 0])
    expect(extensionLocked).toBe(true)
    expect(holder.unlocked).toBe(true)
  })

  it('clears the signer and extension through the same lock boundary', async () => {
    const pair = await crypto.subtle.generateKey({ name: 'Ed25519' }, true, ['sign', 'verify'])
    const holder = new VaultSignerHolder()
    await holder.unlock(new Uint8Array(await crypto.subtle.exportKey('pkcs8', pair.privateKey)), 1)
    const order: string[] = []
    applyVaultLock(
      sessionWithKeys(),
      holder,
      () => { order.push('pump') },
      () => { order.push(holder.unlocked ? 'extension-before-clear' : 'extension') },
    )
    expect(holder.unlocked).toBe(false)
    expect(order).toEqual(['pump', 'extension'])
  })

  it('zeroizes the session and signer before an asynchronous signing pump stops', async () => {
    const pair = await crypto.subtle.generateKey({ name: 'Ed25519' }, true, ['sign', 'verify'])
    const holder = new VaultSignerHolder()
    await holder.unlock(new Uint8Array(await crypto.subtle.exportKey('pkcs8', pair.privateKey)), 1)
    const session = sessionWithKeys()
    let finishStop!: () => void
    const stopping = new Promise<void>((resolve) => { finishStop = resolve })
    const order: string[] = []

    const locked = applyVaultLock(session, holder, () => {
      order.push('pump-stop-requested')
      return stopping
    }, () => { order.push('extension-locked') })

    expect(holder.unlocked).toBe(false)
    expect([...session.shared.dek]).toEqual([0, 0, 0])
    expect([...session.personal.dek]).toEqual([0, 0, 0])
    expect(order).toEqual(['pump-stop-requested', 'extension-locked'])
    finishStop()
    await locked
  })

  it('zeroizes the session and signer even when stopping the signing pump throws', async () => {
    const pair = await crypto.subtle.generateKey({ name: 'Ed25519' }, true, ['sign', 'verify'])
    const holder = new VaultSignerHolder()
    await holder.unlock(new Uint8Array(await crypto.subtle.exportKey('pkcs8', pair.privateKey)), 1)
    const session = sessionWithKeys()

    let locked: Promise<void>
    try {
      locked = applyVaultLock(session, holder, () => { throw new Error('pump stop failed') }, () => {})
    } catch {
      throw new Error('lock boundary must finish synchronous zeroization before reporting pump failure')
    }

    expect(holder.unlocked).toBe(false)
    expect([...session.shared.dek]).toEqual([0, 0, 0])
    expect([...session.personal.dek]).toEqual([0, 0, 0])
    await expect(locked!).rejects.toThrow('pump stop failed')
  })
})

describe('autoLockDeferral', () => {
  it('locks as usual when nothing is waiting for a person', () => {
    expect(autoLockDeferral(0, null, 1_000)).toEqual({ lock: true, deferredSince: null })
  })

  it('holds the deadline open while a request waits, and remembers when it started', () => {
    const first = autoLockDeferral(1, null, 1_000)
    expect(first).toEqual({ lock: false, deferredSince: 1_000 })
    expect(autoLockDeferral(1, first.deferredSince, 60_000)).toEqual({ lock: false, deferredSince: 1_000 })
  })

  it('locks once the cap is reached, however many requests keep arriving', () => {
    expect(autoLockDeferral(3, 1_000, 1_000 + AUTO_LOCK_DEFER_CAP_MS)).toEqual({ lock: true, deferredSince: null })
  })

  it('forgets the deferral as soon as the last request is answered', () => {
    expect(autoLockDeferral(0, 1_000, 2_000)).toEqual({ lock: true, deferredSince: null })
  })
})
