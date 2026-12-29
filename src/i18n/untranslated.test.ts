// Keeps the English app free of Japanese: every UI string goes through t(), and every text
// passed to t() has an English entry. A missing entry would show Japanese without any error.
// Run on its own: npx vitest run src/i18n/untranslated.test.ts
import { fileURLToPath } from 'node:url'
import { describe, expect, it } from 'vitest'
import { ADDITIONAL_FIELD_GROUPS } from '../components/additionalFieldCatalog'
import { CATEGORY_NAMES } from '../features/vault/categories'
import { ICON_GROUPS } from '../features/vault/iconCatalog'
import { en } from './en'
import { enCore } from './enCore'
import { enDialogs } from './enDialogs'
import { enFeatures } from './enFeatures'
import { enNative } from './enNative'
import { enScreens } from './enScreens'
import { JAPANESE, translationKeysInSource, translationKeysInTree, untranslatedInSource, untranslatedInTree } from './untranslatedCount'

const SRC = fileURLToPath(new URL('..', import.meta.url))

describe('the untranslated string counter', () => {
  it('counts Japanese literals, templates and JSX text that are not passed to t()', () => {
    const source = [
      "const a = '未訳'",
      "const b = t('訳済み')",
      'const c = `未訳${a}`',
      "const d = t('{n}件', { n: 1 })",
      "const e = 'ascii only'",
      'const f = <p>未訳の本文{t("訳済み")}</p>',
      "type K = '型の文字'",
    ].join('\n')
    expect(untranslatedInSource('x.tsx', source).map((item) => item.text)).toEqual(['未訳', '未訳', '未訳の本文'])
  })

  it('counts title, aria-label and placeholder attributes', () => {
    const source = [
      '<button title="題" aria-label="名札" />',
      '<input placeholder="入れる例" />',
      "<button title={t('訳済み')} aria-label={`${name}を閉じる`} />",
    ].join('\n')
    expect(untranslatedInSource('x.tsx', source).map((item) => item.text)).toEqual(['題', '名札', '入れる例', 'を閉じる'])
  })

  it('counts .ts sources and skips text marked as data', () => {
    const source = [
      "export const label = () => '未訳'",
      'export function fail(): never { throw new Error(`失敗${1}`) }',
      '// i18n-data: words matched against titles',
      "const KEYWORDS = ['銀行', '証券']",
      'const map = {',
      '  // i18n-data: stored in the vault',
      "  memo: 'まとめた欄',",
      "  shown: '表示',",
      '}',
    ].join('\n')
    expect(untranslatedInSource('x.ts', source).map((item) => item.text)).toEqual(['未訳', '失敗', '表示'])
  })
})

describe('the texts passed to t()', () => {
  it('are read from t() and tKey(), not from other calls', () => {
    const source = "t('訳す'); tKey('定数'); other('別'); t(flag ? 'a' : 'b')"
    expect(translationKeysInSource('x.ts', source).map((item) => item.text)).toEqual(['訳す', '定数'])
  })
})

describe('the app in English', () => {
  const show = (item: { file: string; line: number; text: string }) => `${item.file}:${item.line} ${item.text}`

  it('has no Japanese UI text outside t()', () => {
    expect(untranslatedInTree(SRC).map(show)).toEqual([])
  })

  it('has English for every text passed to t()', () => {
    const keys = translationKeysInTree(SRC)
    // Guards against the reader silently finding nothing.
    expect(keys.length).toBeGreaterThan(3000)
    expect(keys.filter((item) => !Object.hasOwn(en, item.text)).map(show)).toEqual([])
  })

  it('has English for the names that are shown from data tables', () => {
    const names = [
      ...CATEGORY_NAMES,
      ...ICON_GROUPS.flatMap((group) => [group.name, ...group.icons.map((icon) => icon.label)]),
      ...ADDITIONAL_FIELD_GROUPS.flatMap((group) => [group.label, ...group.fields.map((field) => field.label)]),
    ]
    expect(names.length).toBeGreaterThan(100)
    expect(names.filter((name) => JAPANESE.test(name) && !Object.hasOwn(en, name))).toEqual([])
  })

  it('keeps one English text per Japanese text across the dictionary files', () => {
    const total = [enCore, enDialogs, enFeatures, enNative, enScreens].flatMap((part) => Object.keys(part))
    expect(total.length).toBe(new Set(total).size)
  })
})
