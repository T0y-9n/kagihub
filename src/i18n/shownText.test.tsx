import { renderToStaticMarkup } from 'react-dom/server'
import { afterEach, describe, expect, it } from 'vitest'
import { noticeLabel } from '../components/ItemFieldsEditor'
import { SiteLink } from '../components/SiteLink'
import { shownDay } from '../features/vault/expiryDay'
import { MERGED_MEMO_LABEL, MERGED_ONE_TIME_LABEL } from '../features/vault/duplicateEntries'
import { en } from './en'
import { enCore } from './enCore'
import { enDialogs } from './enDialogs'
import { enFeatures } from './enFeatures'
import { enNative } from './enNative'
import { enScreens } from './enScreens'
import { setLocale, t } from './translate'

afterEach(() => setLocale('ja'))

describe('text assembled from values', () => {
  it('names a reminder as time before the date, not as time ago', () => {
    setLocale('en')
    expect(noticeLabel(30)).toBe('30 days before')
    expect(noticeLabel(365)).toBe('1 year before')
  })

  it('writes a calendar day the way the display language does, whatever the time zone', () => {
    expect(shownDay('2026-12-07')).toBe('2026/12/07')
    setLocale('en')
    expect(shownDay('2026-12-07')).toBe('Dec 7, 2026')
  })

  it('writes import counts and lists as English', () => {
    setLocale('en')
    expect(t('{total}件のうち{selected}件を取り込みます', { total: 12, selected: 1 })).toBe('1 of 12 items will be imported')
    expect(['a', 'b'].join(t('、'))).toBe('a, b')
    expect(t('あと{daysLeft}日', { daysLeft: 1 })).toBe('1 day left')
  })

  it('counts one of something as one', () => {
    setLocale('en')
    expect(t('{changed}件の項目からタグを外しました', { changed: 1 })).toBe('Removed the tag from 1 item')
    expect(t('{value}日前に切れています', { value: 1 })).toBe('Expired 1 day ago')
    expect(t('http:// のままのログインが{visibleHttpCount}件あります', { visibleHttpCount: 1 })).toBe('1 login still uses http://')
    expect(t('http:// のままのログインが{visibleHttpCount}件あります', { visibleHttpCount: 2 })).toBe('2 logins still use http://')
  })

  it('translates the field labels the app itself stores in an item', () => {
    for (const label of [MERGED_MEMO_LABEL, MERGED_ONE_TIME_LABEL, 'ワンタイムコード (TOTP)', 'ワンタイムコード (HOTP)', 'パスワード更新の保留値']) {
      expect(en[label], label).toBeTruthy()
    }
  })

  it('keeps one English text for a key that two dictionary files hold', () => {
    const parts = { enCore, enDialogs, enFeatures, enNative, enScreens }
    for (const [name, part] of Object.entries(parts)) {
      for (const [key, text] of Object.entries(part)) expect(en[key], `${name}: ${key}`).toBe(text)
    }
  })

  it('keeps the recovery sheet the same page in both languages', () => {
    const [japanese, english] = Object.entries(en).find(([key]) => key.startsWith('<!doctype html>'))!
    const skeleton = (html: string) => html.replace(/lang="\w+"/u, '').match(/<style>[\s\S]*?<\/style>|<script>[\s\S]*?<\/script>|<[^>]+>|\{\w+\}/gu)
    expect(skeleton(english)).toEqual(skeleton(japanese))
  })

  it('renders an outside link that keeps its address', () => {
    expect(renderToStaticMarkup(<SiteLink url="https://example.test/guide">guide</SiteLink>)).toContain('href="https://example.test/guide"')
  })
})
