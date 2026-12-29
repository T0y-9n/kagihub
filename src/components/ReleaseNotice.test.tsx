import { renderToStaticMarkup } from 'react-dom/server'
import { afterEach, describe, expect, it } from 'vitest'
import { setLocale } from '../i18n'
import { JAPANESE } from '../i18n/untranslatedCount'
import { ReleaseNoticeSection, ReleaseNoticeToast, type ReleaseCheckResult } from './ReleaseNotice'

afterEach(() => setLocale('ja'))
const page = 'https://github.com/owner/name/releases/latest'
const nothing = () => {}
const section = (latest: string | null, result: ReleaseCheckResult = 'IDLE') => renderToStaticMarkup(
  <ReleaseNoticeSection page={page} latest={latest} auto result={result} onAutoChange={nothing} onCheck={nothing} />)

describe('new version notice', () => {
  it('names the version and offers the download page, not an installation', () => {
    const html = renderToStaticMarkup(<ReleaseNoticeToast version="1.1.0" onOpen={nothing} onDismiss={nothing} />)
    expect(html).toContain('1.1.0')
    expect(html).toContain('ダウンロードのページを開く')
    expect(html).toContain('aria-label="閉じる"')
  })

  it('keeps the link to a found version in the settings', () => {
    expect(section('1.1.0')).toContain(`href="${page}"`)
    expect(section(null)).not.toContain(page)
  })

  it('tells the up-to-date answer from a failed check', () => {
    expect(section(null, 'CURRENT')).toContain('お使いの版が最新です。')
    expect(section(null, 'FAILED')).toContain('確かめられませんでした')
    expect(section(null, 'FAILED')).not.toContain('最新です')
  })

  it('is written in English when English is chosen', () => {
    setLocale('en')
    for (const result of ['IDLE', 'CHECKING', 'CURRENT', 'FAILED'] as const) expect(section('1.1.0', result)).not.toMatch(JAPANESE)
    expect(renderToStaticMarkup(<ReleaseNoticeToast version="1.1.0" onOpen={nothing} onDismiss={nothing} />)).not.toMatch(JAPANESE)
  })
})
