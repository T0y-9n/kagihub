import { readdirSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, expect, it } from 'vitest'
import {
  CLIPBOARD_CLEAR_MS,
  browserSecretClipboard,
  clipboardClearDeadline,
  desktopClearRequest,
  desktopSecretClipboard,
  desktopWriteRequest,
  overtakenCopyMustClear,
  selectSecretClipboard,
} from './clipboardGuard'

describe('secret clipboard routing', () => {
  it('routes desktop secret copies through the native write and matching-hash clear commands', () => {
    const text = '履歴から除く値'
    const hash = 'a'.repeat(64)

    expect(selectSecretClipboard(true)).toBe(desktopSecretClipboard)
    expect(desktopWriteRequest(text)).toEqual(['secure_clipboard_write', { text }])
    expect(desktopClearRequest(hash)).toEqual(['secure_clipboard_clear_if', { expectedSha256: hash }])
  })

  it('keeps browser copies on the browser clipboard and schedules clearing thirty seconds later', () => {
    const copiedAt = 1_234

    expect(selectSecretClipboard(false)).toBe(browserSecretClipboard)
    expect(clipboardClearDeadline(copiedAt)).toBe(copiedAt + CLIPBOARD_CLEAR_MS)
    expect(CLIPBOARD_CLEAR_MS).toBe(30_000)
  })
})

describe('a copy that was overtaken while it was being written', () => {
  it('leaves the clipboard alone only when the newer copy is the same secret', () => {
    const secret = crypto.randomUUID()
    expect(overtakenCopyMustClear(secret, secret)).toBe(false)
    // Its write may have landed last, over the newer secret, and nothing else would clear it.
    expect(overtakenCopyMustClear(secret, crypto.randomUUID())).toBe(true)
    // Locking the vault overtook it: the secret must not stay behind.
    expect(overtakenCopyMustClear(secret, null)).toBe(true)
  })
})

describe('callers of the clipboard', () => {
  it('lets only the known non-secret copies write to the clipboard directly', () => {
    // Everything else must go through copySecret, which keeps the value out of the
    // Windows clipboard history and clears it. Add a file here only for a value that
    // is not a secret.
    const root = join(import.meta.dirname, '..', '..')
    const direct = readdirSync(root, { recursive: true, encoding: 'utf8' })
      .map(name => name.replaceAll('\\', '/'))
      .filter(name => /\.tsx?$/.test(name) && !/\.test\.tsx?$/.test(name))
      .filter(name => readFileSync(join(root, name), 'utf8').includes('clipboard.writeText('))
      .sort()

    expect(direct).toEqual([
      'App.tsx', // user name
      'components/DetailPane.tsx', // fields that are not marked as secret
      'features/security/clipboardGuard.ts',
    ])
  })
})
