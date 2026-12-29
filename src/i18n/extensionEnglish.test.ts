// Keeps the browser extension free of Japanese when the browser is not Japanese. The extension is plain
// JavaScript outside src/, so untranslated.test.ts does not see it.
// - Modules (popup, options, page-ui, service worker): text goes through t() of extension/i18n.js.
// - Classic content scripts and the manifest: text is in extension/_locales/.
// - popup.html and options.html: written in Japanese and replaced by translatePage().
import { readdirSync, readFileSync } from 'node:fs'
import { join, relative } from 'node:path'
import { fileURLToPath } from 'node:url'
import { describe, expect, it } from 'vitest'
import { en } from '../../extension/en.js'
import { t } from '../../extension/i18n.js'
import { JAPANESE, translationKeysInSource, untranslatedInSource } from './untranslatedCount'

const EXTENSION = fileURLToPath(new URL('../../extension', import.meta.url))
const read = (file: string) => readFileSync(join(EXTENSION, file), 'utf8')
const messages = (locale: string) => JSON.parse(read(`_locales/${locale}/messages.json`)) as Record<string, { message: string }>

function scripts(directory = EXTENSION): string[] {
  return readdirSync(directory, { withFileTypes: true }).flatMap((entry) => {
    const path = join(directory, entry.name)
    if (entry.isDirectory()) return entry.name === 'e2e' ? [] : scripts(path)
    return entry.name.endsWith('.js') ? [relative(EXTENSION, path).replaceAll('\\', '/')] : []
  })
}

/** Drops the Japanese kept next to a _locales name in message("name", "..."); another test compares it with _locales/ja. */
function withoutMessageCalls(source: string): string {
  return source.replace(/message\("\w+", (?:"[^"\n]*"|`[^`]*`)/gu, 'message(""')
}

const show = (item: { file: string; line: number; text: string }) => `${item.file}:${item.line} ${item.text}`

describe('the extension in English', () => {
  it('has no Japanese text outside t() and message()', () => {
    const files = scripts().filter((file) => file !== 'en.js' && file !== 'errors.js')
    expect(files.length).toBeGreaterThan(20)
    expect(files.flatMap((file) => untranslatedInSource(file, withoutMessageCalls(read(file)))).map(show)).toEqual([])
  })

  it('has English for every text passed to t() and for every error message', () => {
    const keys = [
      ...scripts().flatMap((file) => translationKeysInSource(file, read(file))),
      ...untranslatedInSource('errors.js', read('errors.js')),
    ]
    expect(keys.length).toBeGreaterThan(300)
    expect(keys.filter((item) => !Object.hasOwn(en, item.text)).map(show)).toEqual([])
  })

  it('has English texts without Japanese and with the same placeholders', () => {
    const names = (text: string) => [...text.matchAll(/\{(\w+)(?:\|[^{}]*)?\}/gu)].map((match) => match[1]).sort().join()
    expect(Object.values(en).filter((text) => JAPANESE.test(text))).toEqual([])
    expect(Object.entries(en).filter(([japanese, english]) => names(japanese) !== names(english))).toEqual([])
  })

  // test/extension-english.browser.mjs opens the two pages in an English Chromium; this names the missing text faster.
  it('has English for every text written in the popup and the options page', () => {
    for (const file of ['popup.html', 'options.html']) {
      const html = read(file)
      const written = [
        ...[...html.matchAll(/>([^<]+)</gu)].map((match) => match[1]!.replace(/\s+/gu, ' ').trim()),
        ...[...html.matchAll(/="([^"]*)"/gu)].map((match) => match[1]!),
      ].filter((text) => JAPANESE.test(text))
      expect(written.length).toBeGreaterThan(8)
      expect(written.filter((text) => !Object.hasOwn(en, text)), file).toEqual([])
    }
  })

  it('stays Japanese where neither chrome.i18n nor a page language exists', () => {
    expect(t('{count}件のローカルモデルを検出しました。', { count: 2 })).toBe('2件のローカルモデルを検出しました。')
  })
})

describe('_locales', () => {
  it('defines the same names in Japanese and English, and no Japanese in English', () => {
    expect(Object.keys(messages('en'))).toEqual(Object.keys(messages('ja')))
    expect(Object.values(messages('en')).filter((entry) => JAPANESE.test(entry.message))).toEqual([])
  })

  it('defines every name the manifest and the content scripts ask for', () => {
    const asked = [
      ...[...read('manifest.json').matchAll(/__MSG_(\w+)__/gu)].map((match) => match[1]),
      ...scripts().flatMap((file) => [...read(file).matchAll(/message\("(\w+)", ("[^"\n]*"|`)/gu)].map((match) => match[1])),
    ]
    expect(new Set(asked)).toEqual(new Set(Object.keys(messages('ja'))))
    expect(JAPANESE.test(read('manifest.json'))).toBe(false)
  })

  it('keeps the Japanese text in the scripts equal to _locales/ja', () => {
    for (const file of scripts()) {
      for (const [, name, literal] of read(file).matchAll(/message\("(\w+)", ("[^"\n]*")/gu)) {
        expect(messages('ja')[name!]!.message, `${file} ${name}`).toBe(JSON.parse(literal!))
      }
    }
  })
})
