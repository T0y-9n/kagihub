import { afterEach, describe, expect, it } from 'vitest'
import { failureText } from './failureText'
import { setLocale } from './index'

afterEach(() => setLocale('ja'))

describe('what a person reads when something fails', () => {
  it('keeps the words written for them', () => {
    expect(failureText(new Error('この端末は失効しています。'), '接続できませんでした。')).toBe('この端末は失効しています。')
    setLocale('en')
    expect(failureText(new Error('This device was revoked.'), 'Could not connect.')).toBe('This device was revoked.')
  })
  it('does not show internal English on the Japanese screen', () => {
    expect(failureText(new Error('TOTP secret is not Base32'), '読めませんでした。')).toBe('読めませんでした。')
    expect(failureText(new SyntaxError('Unexpected token < in JSON'), '読めませんでした。')).toBe('読めませんでした。')
  })
  it('does not show codes, browser errors or the other language on the English screen', () => {
    setLocale('en')
    expect(failureText(new Error('CARD_ERROR'), 'Could not read the card.')).toBe('Could not read the card.')
    expect(failureText(new TypeError('Failed to fetch'), 'Could not connect.')).toBe('Could not connect.')
    expect(failureText(new DOMException('The operation failed', 'OperationError'), 'Could not open.')).toBe('Could not open.')
    expect(failureText(new Error('この端末は失効しています。'), 'Could not connect.')).toBe('Could not connect.')
  })
  it('falls back for anything without words', () => {
    expect(failureText('x', '失敗しました。')).toBe('失敗しました。')
    expect(failureText(new Error(''), '失敗しました。')).toBe('失敗しました。')
  })
})
