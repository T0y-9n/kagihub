import { afterEach, describe, expect, it } from 'vitest'
import { collectStartupMarks, markStartup } from './startupTiming'

describe('collectStartupMarks', () => {
  afterEach(() => performance.clearMarks())

  it('turns the page marks into epoch milliseconds the desktop can line up with its own stages', () => {
    const before = Date.now()
    markStartup('vault_checked')
    const after = Date.now()
    const marks = collectStartupMarks()
    const checked = marks.find(([name]) => name === 'vault_checked')
    expect(checked).toBeDefined()
    // performance.timeOrigin + startTime and Date.now() run on different clocks; allow a few ms.
    expect(checked![1]).toBeGreaterThanOrEqual(before - 5)
    expect(checked![1]).toBeLessThanOrEqual(after + 5)
  })

  it('keeps the marks in the order they were made', () => {
    markStartup('main')
    markStartup('first_effect')
    expect(collectStartupMarks().map(([name]) => name).filter((name) => name === 'main' || name === 'first_effect'))
      .toEqual(['main', 'first_effect'])
  })
})
