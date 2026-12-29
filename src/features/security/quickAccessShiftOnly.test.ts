import { expect, it } from 'vitest'
import { normalizeGlobalShortcut } from './quickAccessSettings'

it('refuses a system-wide shortcut that is only a capital letter being typed', () => {
  for (const value of ['Shift+A', 'shift+7', 'Shift+Space']) expect(normalizeGlobalShortcut(value), value).toBeNull()
  for (const value of ['Ctrl+Shift+A', 'Alt+A', 'Shift+Win+7', 'Shift+F5']) expect(normalizeGlobalShortcut(value), value).toBe(value)
})
