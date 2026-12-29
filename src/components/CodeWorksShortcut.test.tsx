import { expect, it } from 'vitest'
import { codeWorksShortcutVisible } from './CodeWorksShortcut'

it('offers the CodeWorks shortcut only on a device that has the connection', () => {
  expect(codeWorksShortcutVisible(null)).toBe(false)
  expect(codeWorksShortcutVisible('unset')).toBe(false)
  expect(codeWorksShortcutVisible('saved')).toBe(true)
  // A broken record must stay reachable so that it can be repaired.
  expect(codeWorksShortcutVisible('unreadable')).toBe(true)
})
