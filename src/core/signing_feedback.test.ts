import { describe, expect, it } from 'vitest'
import { signingFeedback } from './signing_feedback'

describe('Code:Rei signing feedback', () => {
  it('shows results only for requests that require human approval', () => {
    expect(signingFeedback(0, true).showApprovalResult).toBe(false)
    expect(signingFeedback(0, false).showApprovalResult).toBe(false)
    expect(signingFeedback(0, true, 'deletion').showApprovalResult).toBe(true)
    expect(signingFeedback(0, false, 'deletion').showApprovalResult).toBe(true)
  })

  it('shows one warning after three consecutive automatic failures, until a success', () => {
    const first = signingFeedback(0, false)
    const second = signingFeedback(first.failures, false)
    const third = signingFeedback(second.failures, false)
    expect([first.warning, second.warning, third.warning]).toEqual([false, false, true])
    expect(signingFeedback(third.failures, false)).toEqual(third)
    expect(signingFeedback(third.failures, true, 'deletion').warning).toBe(true)
    expect(signingFeedback(third.failures, true)).toEqual({ failures: 0, warning: false, showApprovalResult: false })
  })
})
