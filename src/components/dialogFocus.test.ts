import { describe, expect, it } from 'vitest'
import * as dialogFocus from './dialogFocus'

describe('escapeClosesThisDialog', () => {
  // Stand-ins for the open dialog elements, in document order (a dialog opened on top comes later).
  const entryDialog = { name: 'entry' }
  const historyDialog = { name: 'history' }

  it('lets Escape close the edit dialog when nothing is open on top of it', () => {
    const escapeClosesThisDialog = (dialogFocus as Record<string, unknown>).escapeClosesThisDialog as
      (event: { key: string; defaultPrevented: boolean }, own: unknown, open: readonly unknown[]) => boolean
    expect(escapeClosesThisDialog({ key: 'Escape', defaultPrevented: false }, entryDialog, [entryDialog])).toBe(true)
  })

  it('leaves the edit dialog open when Escape belongs to a dialog on top of it, so typed changes are not lost', () => {
    const escapeClosesThisDialog = (dialogFocus as Record<string, unknown>).escapeClosesThisDialog as
      (event: { key: string; defaultPrevented: boolean }, own: unknown, open: readonly unknown[]) => boolean
    expect(escapeClosesThisDialog({ key: 'Escape', defaultPrevented: false }, entryDialog, [entryDialog, historyDialog])).toBe(false)
    expect(escapeClosesThisDialog({ key: 'Escape', defaultPrevented: true }, entryDialog, [entryDialog])).toBe(false)
    expect(escapeClosesThisDialog({ key: 'Enter', defaultPrevented: false }, entryDialog, [entryDialog])).toBe(false)
    expect(escapeClosesThisDialog({ key: 'Escape', defaultPrevented: false }, null, [entryDialog])).toBe(false)
  })
})
