import { describe, expect, it } from 'vitest'
import { extensionSessionRefusal } from './browserExtension'

describe('the message shown when the extension refuses the unlocked session', () => {
  it('tells the person to update and reload the extension when it rejects items the vault already checked', () => {
    // 2026-12-03 20:07 and 20:11: the web vault (0.1.49) sends only items that pass the extension's own check, so
    // INVALID_CREDENTIAL can only come from an older extension. The bare code left the user guessing; the cause
    // both times was an extension that had not been updated (app 0.1.46) and then not reloaded in chrome://extensions.
    const message = extensionSessionRefusal('INVALID_CREDENTIAL')
    expect(message).toContain('INVALID_CREDENTIAL')
    expect(message).toContain('拡張が古い')
    expect(message).toContain('再読み込み')
  })

  it('keeps the plain refusal for other codes and hides anything that is not a short code', () => {
    expect(extensionSessionRefusal('TOO_MANY_CREDENTIALS')).toBe('鍵ハブ拡張がセッションを受理しませんでした（TOO_MANY_CREDENTIALS）。')
    expect(extensionSessionRefusal('<script>')).toBe('鍵ハブ拡張がセッションを受理しませんでした（理由なし）。')
    expect(extensionSessionRefusal(undefined)).toBe('鍵ハブ拡張がセッションを受理しませんでした（理由なし）。')
  })
})
