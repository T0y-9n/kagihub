import { describe, expect, it } from 'vitest'
import { assertSigningDeviceIsThisClient, codeReiSigningFailure } from './codeReiSigning'
import { setLocale } from '../../i18n'

describe('Code:Rei signing device ownership', () => {
  it('refuses to start signing in a browser that syncs with a desktop device token', () => {
    // 2026-12-03: the web vault used the desktop's device token, so both made their own signing key for one device
    // and the server (one key per device) answered 409. Renewing from the browser would evict the desktop key.
    expect(() => assertSigningDeviceIsThisClient('desktop', false)).toThrow('SIGNING_DEVICE_SHARED_WITH_DESKTOP')
  })

  it('lets each client sign for a device of its own kind', () => {
    expect(() => assertSigningDeviceIsThisClient('desktop', true)).not.toThrow()
    expect(() => assertSigningDeviceIsThisClient('browser', false)).not.toThrow()
    expect(() => assertSigningDeviceIsThisClient('iphone', false)).not.toThrow()
  })

  it('tells the person to connect the browser as its own device and offers no renewal', () => {
    setLocale('ja')
    const failure = codeReiSigningFailure(new Error('SIGNING_DEVICE_SHARED_WITH_DESKTOP'), true)
    expect(failure.repairAvailable).toBe(false)
    expect(failure.message).toContain('別の端末')
  })

  it('explains the known reasons in words instead of a code, in both languages', () => {
    try {
      for (const locale of ['ja', 'en'] as const) {
        setLocale(locale)
        for (const code of ['SIGNING_STATE_ROLLBACK', 'CURRENT_DEVICE_UNAVAILABLE']) {
          for (const repair of [true, false]) {
            const failure = codeReiSigningFailure(new Error(code), repair)
            expect(failure.message).not.toContain(code)
            expect(failure.repairAvailable).toBe(repair)
          }
        }
      }
    } finally { setLocale('ja') }
  })
})
