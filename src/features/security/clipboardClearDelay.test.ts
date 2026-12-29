import { readFileSync } from 'node:fs'
import { afterEach, describe, expect, it } from 'vitest'
import {
  CLIPBOARD_CLEAR_CHOICES,
  CLIPBOARD_CLEAR_SETTING,
  DEFAULT_CLIPBOARD_CLEAR,
  clipboardClearFromSettings,
  clipboardClearLabel,
  clipboardClearPhrase,
  clipboardClearSettings,
} from './clipboardClearDelay'
import {
  clipboardClearDeadline,
  currentClipboardClearSeconds,
  setClipboardClearSeconds,
} from './clipboardGuard'

afterEach(() => setClipboardClearSeconds(DEFAULT_CLIPBOARD_CLEAR))

describe('clipboard clear delay choice', () => {
  it('offers 10, 20, 30, 60 and 90 seconds or never, with 30 seconds as the default', () => {
    expect(CLIPBOARD_CLEAR_CHOICES).toEqual([10, 20, 30, 60, 90, 'never'])
    expect(DEFAULT_CLIPBOARD_CLEAR).toBe(30)
    expect(CLIPBOARD_CLEAR_CHOICES.map(clipboardClearLabel)).toEqual(['10秒', '20秒', '30秒', '60秒', '90秒', '消さない'])
  })

  it('reads the stored choice from the encrypted settings and falls back to 30 seconds for anything unknown', () => {
    expect(clipboardClearFromSettings(undefined)).toBe(30)
    expect(clipboardClearFromSettings({})).toBe(30)
    expect(clipboardClearFromSettings({ [CLIPBOARD_CLEAR_SETTING]: 45 })).toBe(30)
    expect(clipboardClearFromSettings({ [CLIPBOARD_CLEAR_SETTING]: '10' })).toBe(30)
    for (const choice of CLIPBOARD_CLEAR_CHOICES) expect(clipboardClearFromSettings(clipboardClearSettings(choice))).toBe(choice)
  })

  it('tells the person what happens to the copy in the notice', () => {
    expect(clipboardClearPhrase(10)).toBe('10秒後に消します')
    expect(clipboardClearPhrase(90)).toBe('90秒後に消します')
    expect(clipboardClearPhrase('never')).toBe('ロックするまで残します')
  })
})

describe('clipboard guard follows the chosen delay', () => {
  it('schedules the clear at the chosen number of seconds after the copy', () => {
    const copiedAt = 5_000
    expect(currentClipboardClearSeconds()).toBe(30)
    expect(clipboardClearDeadline(copiedAt)).toBe(copiedAt + 30_000)
    setClipboardClearSeconds(10)
    expect(currentClipboardClearSeconds()).toBe(10)
    expect(clipboardClearDeadline(copiedAt)).toBe(copiedAt + 10_000)
    setClipboardClearSeconds(90)
    expect(clipboardClearDeadline(copiedAt)).toBe(copiedAt + 90_000)
  })

  it('schedules no timed clear when set to never (locking still clears it)', () => {
    setClipboardClearSeconds('never')
    expect(clipboardClearDeadline(5_000)).toBeNull()
  })
})

describe('no copy notice keeps the old fixed 30 seconds', () => {
  const callers = [
    '../../App.tsx',
    '../../components/GeneratedPasswordHistoryDialog.tsx',
    '../../components/PasswordGenerator.tsx',
    '../../components/SiteRotationPanel.tsx',
  ]
  it.each(callers)('%s says the chosen delay instead of a fixed 30 seconds', (path) => {
    const source = readFileSync(new URL(path, import.meta.url), 'utf8')
    expect(source).toContain('copySecret')
    expect(source).not.toMatch(/30\s?秒(後|で)?[^。」]*(消|消去)/u)
  })

  it('the app reads the choice after unlocking and saves it through the encrypted personal settings', () => {
    const app = readFileSync(new URL('../../App.tsx', import.meta.url), 'utf8')
    expect(app).toMatch(/readLocalClipboardClearSeconds\(/)
    expect(app).toMatch(/saveLocalClipboardClearSeconds\(/)
    expect(app).toMatch(/setClipboardClearSeconds\(/)
    // The choice is never kept in localStorage.
    expect(app).not.toMatch(/localStorage[^\n]*clipboard/iu)
  })
})
