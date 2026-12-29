import { renderToStaticMarkup } from 'react-dom/server'
import { afterEach, describe, expect, it } from 'vitest'
import { LockScreen } from '../components/LockScreen'
import { SecuritySettingsDialog } from '../components/SecuritySettingsDialog'
import { SetupScreen } from '../components/SetupScreen'
import { bulkDeletionNotice } from '../features/vault/entryDeletion'
import { unlockLocalVault } from '../storage/vaultPersistence'
import { noticeDuration } from '../components/VaultStatusNotice'
import { en } from './en'
import { nativeText } from './nativeText'
import { applyDocumentLanguage, detectLocale, formatLocale, getFormatLocale, getLocale, readLocale, saveLocale, sentenceGap, setLocale, t } from './index'

const JAPANESE = /[぀-ヿ㐀-鿿！-｠]/u

/** A plain key-value store with the two Storage methods the locale setting uses. */
function memoryStorage(): Pick<Storage, 'getItem' | 'setItem'> {
  const values = new Map<string, string>()
  return { getItem: (key) => values.get(key) ?? null, setItem: (key, value) => { values.set(key, value) } }
}

afterEach(() => { setLocale('ja') })

describe('t()', () => {
  // A field label comes from the user or an import file, so it can be the name of any object member.
  it('returns a text named like a built-in object member unchanged', () => {
    setLocale('en')
    for (const text of ['constructor', 'toString', '__proto__', 'hasOwnProperty']) {
      expect(t(text)).toBe(text)
      expect(t(text, { count: 1 })).toBe(text)
      expect(nativeText(text)).toBe(text)
    }
  })
})

describe('noticeDuration()', () => {
  it('keeps a short notice for three seconds and a long one long enough to read', () => {
    expect(noticeDuration('コピーしました')).toBe(3000)
    expect(noticeDuration('保存できませんでした。金庫を開き直し、保存先を確認してください。')).toBeGreaterThanOrEqual(5000)
    expect(noticeDuration('あ'.repeat(500))).toBe(15000)
  })
})

describe('sentenceGap()', () => {
  // Japanese sentences sit side by side; English ones need a space, or "never sent.Refreshed" runs together.
  it('is empty in Japanese and a space in English', () => {
    expect(sentenceGap()).toBe('')
    setLocale('en')
    expect(sentenceGap()).toBe(' ')
  })
})

describe('t()', () => {
  it('returns the Japanese text itself while the language is Japanese', () => {
    expect(getLocale()).toBe('ja')
    expect(t('金庫を開く')).toBe('金庫を開く')
  })

  it('returns the English text from the dictionary once the language is English', () => {
    setLocale('en')
    expect(t('金庫を開く')).toBe(en['金庫を開く'])
    expect(t('金庫を開く')).not.toMatch(JAPANESE)
  })

  it('falls back to the Japanese text when the dictionary has no entry', () => {
    setLocale('en')
    const missing = 'この文はどの辞書にも載っていない'
    expect(en[missing]).toBeUndefined()
    expect(t(missing)).toBe(missing)
  })

  it('fills {name} placeholders in both languages', () => {
    expect(t('{count}件を選択中', { count: 3 })).toBe('3件を選択中')
    setLocale('en')
    expect(t('{count}件を選択中', { count: 3 })).toBe('3 selected')
    expect(t('辞書に無い{count}件', { count: 2 })).toBe('辞書に無い2件')
  })

  it('writes one item and many items apart in English', () => {
    setLocale('en')
    expect(t('{count}件を印刷', { count: 1 })).toBe('Print 1 item')
    expect(t('{count}件を印刷', { count: 0 })).toBe('Print 0 items')
    expect(t('{count}件を印刷', { count: 12 })).toBe('Print 12 items')
  })
})

describe('the language setting', () => {
  it('follows the OS language: Japanese stays Japanese, anything else becomes English', () => {
    expect(detectLocale(['ja-JP'])).toBe('ja')
    expect(detectLocale(['ja'])).toBe('ja')
    expect(detectLocale(['en-US', 'ja-JP'])).toBe('en')
    expect(detectLocale(['fr-FR'])).toBe('en')
    expect(detectLocale([])).toBe('en')
  })

  it('writes dates the way of the browser region when both are English, and the way of the shown language otherwise', () => {
    expect(formatLocale('en', ['en-GB', 'ja-JP'])).toBe('en-GB')
    expect(formatLocale('en', ['EN-au'])).toBe('en-AU')
    expect(formatLocale('en', ['ja-JP', 'en-GB'])).toBe('en')
    expect(formatLocale('ja', ['en-GB'])).toBe('ja')
    expect(formatLocale('ja', ['ja-JP'])).toBe('ja')
    expect(formatLocale('en', [])).toBe('en')
    expect(formatLocale('en', ['en_US.UTF-8'])).toBe('en')
    expect(getFormatLocale()).toBe('ja')
  })

  it('is saved per device and read back ahead of the OS language', () => {
    const storage = memoryStorage()
    expect(readLocale(storage, ['ja-JP'])).toBe('ja')
    saveLocale('en', storage)
    expect(readLocale(storage, ['ja-JP'])).toBe('en')
    saveLocale('ja', storage)
    expect(readLocale(storage, ['en-US'])).toBe('ja')
  })

  it('ignores a stored value that is not a known language', () => {
    const storage = memoryStorage()
    storage.setItem('key-vault:language', 'xx')
    expect(readLocale(storage, ['en-US'])).toBe('en')
  })

  it('sets the lang attribute of the page', () => {
    const root = { lang: 'ja' }
    applyDocumentLanguage('en', root)
    expect(root.lang).toBe('en')
    applyDocumentLanguage('ja', root)
    expect(root.lang).toBe('ja')
  })
})

describe('the English dictionary', () => {
  it('has no Japanese characters left in any English text', () => {
    const leftovers = Object.entries(en).filter(([, english]) => JAPANESE.test(english))
    expect(leftovers).toEqual([])
  })

  it('keeps every {placeholder} of the Japanese text in the English text', () => {
    const names = (text: string) => [...text.matchAll(/\{(\w+)(?:\|[^{}]*)?\}/gu)].map((match) => match[1]).sort()
    const mismatched = Object.entries(en).filter(([japanese, english]) => names(japanese).join() !== names(english).join())
    expect(mismatched).toEqual([])
  })
})

describe('screens in English', () => {
  it('shows the unlock screen in English', () => {
    setLocale('en')
    const html = renderToStaticMarkup(<LockScreen onUnlock={unlockLocalVault} requests={[]} windowsHello={{ enabled: true }} />)
    expect(html).toContain('Unlock your vault')
    expect(html).toContain('Vault passphrase')
    expect(html).not.toContain('金庫を開く')
    expect(html).not.toMatch(JAPANESE)
  })

  it('shows the first-run setup screen in English', () => {
    setLocale('en')
    const html = renderToStaticMarkup(<SetupScreen onCreate={async () => {}} onRestore={async () => {}} onPaired={() => {}} />)
    expect(html).toContain('Create a new vault')
    expect(html).not.toMatch(JAPANESE)
  })

  it('shows the settings window in English with the language choice', () => {
    setLocale('en')
    const html = renderToStaticMarkup(<SecuritySettingsDialog entries={[]} value={5} onChange={() => {}} onOpenEntry={() => {}} onClose={() => {}}
      clipboardClear={60} onClipboardClearChange={() => {}} />)
    expect(html).toContain('id="security-title">Settings</h2>')
    expect(html).toMatch(/<select[^>]*aria-label="Language"/u)
    expect(html).toContain('>English</option>')
    expect(html).toContain('>日本語</option>')
    expect(html).not.toContain('セキュリティ')
  })

  it('reports a move to the trash in English', () => {
    setLocale('en')
    const message = bulkDeletionNotice(3, '', 30)
    expect(message).toContain('Moved 3 items to the trash.')
    expect(message).toContain('30 days')
    expect(message).not.toMatch(JAPANESE)
  })

  it('shows every Japanese-free part of the settings window in English, except the language name and the credit line', () => {
    setLocale('en')
    const html = renderToStaticMarkup(<SecuritySettingsDialog entries={[]} value={5} onChange={() => {}} onOpenEntry={() => {}} onClose={() => {}}
      clipboardClear={60} onClipboardClearChange={() => {}} onListAutoChange={() => {}} onOpenUnlockKeyChange={() => {}} onTravelModeRequest={() => {}} onEmergencyKitRequest={() => {}} />)
    const japanese = html.replace(/<[^>]+>/gu, '\n').split('\n').filter((text) => JAPANESE.test(text))
    expect(japanese).toEqual(['日本語', 'Based on KagiHub (鍵ハブ) by T0y-9n'])
  })

  it('offers the language choice in Japanese too', () => {
    const html = renderToStaticMarkup(<SecuritySettingsDialog entries={[]} value={5} onChange={() => {}} onOpenEntry={() => {}} onClose={() => {}} />)
    expect(html).toMatch(/<select[^>]*aria-label="言語"/u)
  })
})
