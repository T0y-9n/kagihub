import { spawnSync } from 'node:child_process'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { pathToFileURL } from 'node:url'
import { describe, expect, it } from 'vitest'
import {
  DEFAULT_KEYBOARD_SHORTCUTS,
  captureKeyboardShortcut,
  findKeyboardShortcutConflict,
  keyboardShortcutAction,
  keyboardShortcutDescriptions,
  keyboardShortcutLabel,
  resetAllKeyboardShortcuts,
  resetKeyboardShortcut,
  updateKeyboardShortcut,
  type KeyboardShortcutInput,
} from './keyboardShortcuts'

const key = (value: string, extra: Partial<KeyboardShortcutInput> = {}): KeyboardShortcutInput => ({
  key: value,
  ctrlKey: true,
  metaKey: false,
  shiftKey: false,
  altKey: false,
  inInput: false,
  hasTextSelection: false,
  dialogOpen: false,
  ...extra,
})

describe('keyboardShortcutAction', () => {
  it.each([
    ['f', 'focus-search'],
    ['b', 'copy-username'],
    ['c', 'copy-password'],
    ['u', 'open-site'],
    ['n', 'new-entry'],
    ['e', 'edit-entry'],
    ['l', 'lock-vault'],
    ['/', 'show-shortcuts'],
  ] as const)('maps Ctrl+%s to %s', (pressed, action) => {
    expect(keyboardShortcutAction(key(pressed))).toBe(action)
  })

  it('maps Ctrl+Shift+C to copying the current confirmation code', () => {
    expect(keyboardShortcutAction(key('C', { shiftKey: true }))).toBe('copy-totp')
  })

  it('accepts the Mac Command key in place of Ctrl', () => {
    expect(keyboardShortcutAction(key('f', { ctrlKey: false, metaKey: true }))).toBe('focus-search')
  })

  it('keeps ordinary copy behavior inside an input', () => {
    expect(keyboardShortcutAction(key('c', { inInput: true }))).toBeNull()
  })

  it('keeps ordinary copy behavior when page text is selected', () => {
    expect(keyboardShortcutAction(key('c', { hasTextSelection: true }))).toBeNull()
  })

  it('allows only search and lock while a dialog is open', () => {
    expect(keyboardShortcutAction(key('f', { dialogOpen: true }))).toBe('focus-search')
    // Search closes the dialog on top; one that holds unsaved or one-time content must stay.
    expect(keyboardShortcutAction(key('f', { dialogOpen: true, dialogHoldsWork: true }))).toBeNull()
    expect(keyboardShortcutAction(key('l', { dialogOpen: true, dialogHoldsWork: true }))).toBe('lock-vault')
    expect(keyboardShortcutAction(key('l', { dialogOpen: true }))).toBe('lock-vault')
    expect(keyboardShortcutAction(key('n', { dialogOpen: true }))).toBeNull()
    expect(keyboardShortcutAction(key('F1', { ctrlKey: false, dialogOpen: true }))).toBeNull()
  })

  it('opens the shortcut list with F1 without a modifier', () => {
    expect(keyboardShortcutAction(key('F1', { ctrlKey: false }))).toBe('show-shortcuts')
  })

  it('ignores Alt combinations and unrelated keys', () => {
    expect(keyboardShortcutAction(key('f', { altKey: true }))).toBeNull()
    expect(keyboardShortcutAction(key('x'))).toBeNull()
  })

  it('uses a changed key and leaves the old key unused', () => {
    const shortcuts = updateKeyboardShortcut(DEFAULT_KEYBOARD_SHORTCUTS, 'focus-search', {
      key: 'k', ctrlOrMeta: true, shift: true, alt: false,
    })

    expect(keyboardShortcutAction(key('k', { shiftKey: true }), shortcuts)).toBe('focus-search')
    expect(keyboardShortcutAction(key('f'), shortcuts)).toBeNull()
  })

  it('keeps the input copy guard on the changed password-copy key', () => {
    const shortcuts = updateKeyboardShortcut(DEFAULT_KEYBOARD_SHORTCUTS, 'copy-password', {
      key: 'k', ctrlOrMeta: true, shift: false, alt: false,
    })

    expect(keyboardShortcutAction(key('k', { inInput: true }), shortcuts)).toBeNull()
    expect(keyboardShortcutAction(key('k'), shortcuts)).toBe('copy-password')
  })
})

describe('shortcut capture and conflicts', () => {
  it('reads Ctrl, Shift, and a letter as one shortcut', () => {
    expect(captureKeyboardShortcut(key('K', { shiftKey: true }))).toEqual({
      status: 'accepted',
      binding: { key: 'k', ctrlOrMeta: true, shift: true, alt: false },
    })
  })

  it('reads Mac Command as the same cross-platform modifier', () => {
    expect(captureKeyboardShortcut(key('K', { ctrlKey: false, metaKey: true }))).toEqual({
      status: 'accepted',
      binding: { key: 'k', ctrlOrMeta: true, shift: false, alt: false },
    })
  })

  it('reads Alt and Shift together', () => {
    expect(captureKeyboardShortcut(key('K', { ctrlKey: false, shiftKey: true, altKey: true }))).toEqual({
      status: 'accepted',
      binding: { key: 'k', ctrlOrMeta: false, shift: true, alt: true },
    })
  })

  it('rejects a character key without Ctrl, Command, or Alt', () => {
    expect(captureKeyboardShortcut(key('k', { ctrlKey: false }))).toEqual({
      status: 'rejected',
      reason: '文字キーには Ctrl、Cmd、Alt のいずれかを付けてください。',
    })
  })

  it('keeps the existing unmodified F1 exception available', () => {
    expect(captureKeyboardShortcut(key('F1', { ctrlKey: false }))).toEqual({
      status: 'accepted',
      binding: { key: 'F1', ctrlOrMeta: false, shift: false, alt: false },
    })
  })

  it('rejects unmodified Tab so keyboard focus movement stays available', () => {
    expect(captureKeyboardShortcut(key('Tab', { ctrlKey: false }))).toEqual({
      status: 'rejected',
      reason: '修飾キーなしで使えるのは F1 だけです。',
    })
  })

  it('accepts a named key when Ctrl or Command is present', () => {
    expect(captureKeyboardShortcut(key('Enter'))).toEqual({
      status: 'accepted',
      binding: { key: 'Enter', ctrlOrMeta: true, shift: false, alt: false },
    })
  })

  it('finds which operation already uses the combination', () => {
    expect(findKeyboardShortcutConflict(DEFAULT_KEYBOARD_SHORTCUTS, 'new-entry', {
      key: 'e', ctrlOrMeta: true, shift: false, alt: false,
    })).toEqual({ action: 'edit-entry', description: '選んだ項目を編集' })
  })
})

describe('saved shortcuts', () => {
  it('writes and reads the browser localStorage file and falls back from broken JSON', () => {
    const directory = mkdtempSync(join(tmpdir(), 'key-vault-shortcuts-'))
    const storageFile = join(directory, 'local-storage.json')
    const moduleUrl = pathToFileURL(resolve('src/features/shortcuts/keyboardShortcuts.ts')).href
    const script = `
      import {
        DEFAULT_KEYBOARD_SHORTCUTS, keyboardShortcutLabel, readKeyboardShortcuts,
        saveKeyboardShortcuts, updateKeyboardShortcut,
      } from ${JSON.stringify(moduleUrl)};
      localStorage.clear();
      const changed = updateKeyboardShortcut(DEFAULT_KEYBOARD_SHORTCUTS, 'focus-search', {
        key: 'k', ctrlOrMeta: true, shift: true, alt: false,
      });
      saveKeyboardShortcuts(changed);
      const restored = keyboardShortcutLabel(readKeyboardShortcuts(), 'focus-search');
      const moved = updateKeyboardShortcut(changed, 'copy-username', {
        key: 'm', ctrlOrMeta: true, shift: false, alt: false,
      });
      const reused = updateKeyboardShortcut(moved, 'focus-search', {
        key: 'b', ctrlOrMeta: true, shift: false, alt: false,
      });
      saveKeyboardShortcuts(reused);
      const reusedDefault = keyboardShortcutLabel(readKeyboardShortcuts(), 'focus-search');
      localStorage.setItem('key-vault:keyboard-shortcuts', '{broken');
      const fallback = keyboardShortcutLabel(readKeyboardShortcuts(), 'focus-search');
      localStorage.setItem('key-vault:keyboard-shortcuts', JSON.stringify({
        version: 1,
        overrides: { 'focus-search': { key: 'control', ctrlOrMeta: true, shift: false, alt: false } },
      }));
      const invalidKey = keyboardShortcutLabel(readKeyboardShortcuts(), 'focus-search');
      localStorage.setItem('key-vault:keyboard-shortcuts', JSON.stringify({
        version: 1,
        overrides: { 'focus-search': { key: 'b', ctrlOrMeta: true, shift: false, alt: false } },
      }));
      const duplicate = keyboardShortcutLabel(readKeyboardShortcuts(), 'focus-search');
      process.stdout.write(JSON.stringify({ restored, reusedDefault, fallback, invalidKey, duplicate }));
    `

    try {
      const result = spawnSync(process.execPath, [
        '--experimental-strip-types', '--experimental-webstorage', `--localstorage-file=${storageFile}`,
        '--input-type=module', '--eval', script,
      ], { encoding: 'utf8' })
      expect(result.status, result.stderr).toBe(0)
      expect(JSON.parse(result.stdout)).toEqual({
        restored: 'Ctrl / Cmd + Shift + K',
        reusedDefault: 'Ctrl / Cmd + B',
        fallback: 'Ctrl / Cmd + F',
        invalidKey: 'Ctrl / Cmd + F',
        duplicate: 'Ctrl / Cmd + F',
      })
    } finally {
      rmSync(directory, { recursive: true, force: true })
    }
  })

  it('shows all current bindings for an operation', () => {
    expect(keyboardShortcutLabel(DEFAULT_KEYBOARD_SHORTCUTS, 'show-shortcuts')).toBe('Ctrl / Cmd + / または F1')
  })

  it('resets one operation without changing another, then resets all operations', () => {
    const changedSearch = updateKeyboardShortcut(DEFAULT_KEYBOARD_SHORTCUTS, 'focus-search', {
      key: 'k', ctrlOrMeta: true, shift: false, alt: false,
    })
    const changedBoth = updateKeyboardShortcut(changedSearch, 'new-entry', {
      key: 'm', ctrlOrMeta: true, shift: false, alt: false,
    })

    const searchReset = resetKeyboardShortcut(changedBoth, 'focus-search')
    expect(keyboardShortcutLabel(searchReset, 'focus-search')).toBe('Ctrl / Cmd + F')
    expect(keyboardShortcutLabel(searchReset, 'new-entry')).toBe('Ctrl / Cmd + M')
    expect(resetAllKeyboardShortcuts()).toBe(DEFAULT_KEYBOARD_SHORTCUTS)
  })
})

describe('keyboardShortcutHint', () => {
  it('shows only the shortest key on a menu button, so the menu does not grow a row', async () => {
    const { keyboardShortcutHint } = await import('./keyboardShortcuts')
    expect(keyboardShortcutLabel(DEFAULT_KEYBOARD_SHORTCUTS, 'show-shortcuts')).toContain('または')
    expect(keyboardShortcutHint(DEFAULT_KEYBOARD_SHORTCUTS, 'show-shortcuts')).toBe('F1')
  })

  it('leaves the text-editing keys to an input even when another action was moved onto them', () => {
    for (const pressed of ['v', 'x', 'a', 'z', 'y']) {
      const settings = updateKeyboardShortcut(DEFAULT_KEYBOARD_SHORTCUTS, 'copy-username', { key: pressed, ctrlOrMeta: true, shift: false, alt: false })
      expect(keyboardShortcutAction(key(pressed, { inInput: true }), settings), pressed).toBeNull()
      expect(keyboardShortcutAction(key(pressed), settings), pressed).toBe('copy-username')
    }
    expect(keyboardShortcutAction(key('b', { inInput: true }))).toBe('copy-username')
  })
})

describe('the list of shortcuts in a browser', () => {
  const newEntry = (settings: typeof DEFAULT_KEYBOARD_SHORTCUTS, desktop: boolean) =>
    keyboardShortcutDescriptions(settings, desktop).find(item => item.action === 'new-entry')!.description

  it('says that Ctrl+N, which a browser keeps for its own window, works in the desktop app only', () => {
    expect(newEntry(DEFAULT_KEYBOARD_SHORTCUTS, false)).toContain('（デスクトップ版だけ）')
    expect(newEntry(DEFAULT_KEYBOARD_SHORTCUTS, true)).not.toContain('デスクトップ版')
    const changed = { ...DEFAULT_KEYBOARD_SHORTCUTS, 'new-entry': [{ key: 'k', ctrlOrMeta: true, shift: false, alt: false }] }
    expect(newEntry(changed, false)).not.toContain('デスクトップ版')
    expect(keyboardShortcutDescriptions(DEFAULT_KEYBOARD_SHORTCUTS, false).filter(item => item.description.includes('デスクトップ版'))).toHaveLength(1)
  })
})
