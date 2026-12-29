import { describe, expect, it } from 'vitest'
import { createSigningDeadline, renewSigningUnlock, signingDeadlineExpired } from './signingLifetime'

describe('signing deadline', () => {
  it('closes on either clock and cannot be prolonged by a wall clock rollback', () => {
    const deadline = createSigningDeadline(200, 1_000, 20)
    expect(signingDeadlineExpired(deadline, 1_199, 219)).toBe(false)
    expect(signingDeadlineExpired(deadline, 1_200, 219)).toBe(true)
    expect(signingDeadlineExpired(deadline, 500, 220)).toBe(true)
  })

  it('renews an active signer only on a human unlock of the same vault', () => {
    const first = renewSigningUnlock(null, 'vault-a', 200, 1_000, 20)
    expect(first.reuse).toBe(false)
    const reopened = renewSigningUnlock(first.unlock, 'vault-a', 200, 1_180, 200)
    expect(reopened.reuse).toBe(true)
    expect(signingDeadlineExpired(first.unlock.deadline, 1_200, 220)).toBe(true)
    expect(signingDeadlineExpired(reopened.unlock.deadline, 1_200, 220)).toBe(false)
    expect(renewSigningUnlock(first.unlock, 'vault-a', 200, 1_200, 220).reuse).toBe(false)
    expect(renewSigningUnlock(first.unlock, 'vault-b', 200, 1_180, 200).reuse).toBe(false)
  })
})
