import { afterEach, expect, it } from 'vitest'
import { setLocale, t } from '../../i18n/translate'
import { breachLine, type SiteBreach } from './siteBreaches'

afterEach(() => setLocale('ja'))
const hit = { title: 'Adobe', domain: 'adobe.com', breachDate: '2013-10-04', passwords: false } as SiteBreach

it('writes the day of a breach the way the language writes days, never shifted by the time zone', () => {
  setLocale('ja')
  expect(breachLine(hit)).toContain('2013/10/4')
  setLocale('en')
  expect(breachLine(hit)).toContain('10/4/2013')
})

it('counts one other item in the singular in English', () => {
  setLocale('en')
  expect(t('ほかの{reusedCount}件でも同じパスワードを使用しています。', { reusedCount: 1 })).toContain('1 other item.')
  expect(t('ほかの{reusedCount}件でも同じパスワードを使用しています。', { reusedCount: 2 })).toContain('2 other items.')
})
