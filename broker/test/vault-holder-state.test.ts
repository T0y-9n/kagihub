import { describe, expect, it } from 'vitest'

import { HOLDER_STATE_FRESH_MS, VaultHolderState } from '../src/vault-holder-state.js'

describe('vault holder state', () => {
  it('says nothing until the desktop reports', () => {
    expect(new VaultHolderState(() => 0).current()).toBe(null)
  })

  it('answers the latest report while it is fresh', () => {
    let now = 1_000
    const state = new VaultHolderState(() => now)
    state.report(true)
    expect(state.current()).toBe(true)
    now += HOLDER_STATE_FRESH_MS
    expect(state.current()).toBe(true)
    state.report(false)
    expect(state.current()).toBe(false)
  })

  it('forgets an open report once the desktop stops reporting (it may have exited)', () => {
    let now = 1_000
    const state = new VaultHolderState(() => now)
    state.report(true)
    now += HOLDER_STATE_FRESH_MS + 1
    expect(state.current()).toBe(null)
  })
})
