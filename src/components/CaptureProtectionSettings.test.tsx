import { renderToStaticMarkup } from 'react-dom/server'
import { afterEach, expect, it } from 'vitest'
import { setLocale } from '../i18n'
import { CaptureProtectionSection } from './CaptureProtectionSettings'

afterEach(() => setLocale('ja'))

function checkbox(markup: string, name: string): string {
  const found = (markup.match(/<input[^>]+>/gu) ?? []).find(tag => tag.includes(`aria-label="${name}"`))
  if (!found) throw new Error(`checkbox ${name} がありません`)
  return found
}

it('shows the capture protection switch on in the desktop version', () => {
  const html = renderToStaticMarkup(<CaptureProtectionSection desktop enabled onChange={() => undefined} />)
  const control = checkbox(html, '画面の撮影・録画・共有から窓を隠す')
  expect(control).toContain('type="checkbox"')
  expect(control).toContain('checked=""')
  expect(html).not.toContain('role="note"')
})

it('explains in one line what turning it off exposes', () => {
  const html = renderToStaticMarkup(<CaptureProtectionSection desktop enabled={false} onChange={() => undefined} />)
  expect(checkbox(html, '画面の撮影・録画・共有から窓を隠す')).not.toContain('checked=""')
  expect(html).toContain('role="note"')
  expect(html).toContain('切っている間は、画面共有・録画・スクリーンショットに金庫の中身が映ります。')
})

it('offers no switch in the web version and says it is desktop only', () => {
  const html = renderToStaticMarkup(<CaptureProtectionSection desktop={false} enabled onChange={() => undefined} />)
  expect(html).not.toContain('type="checkbox"')
  expect(html).toContain('デスクトップ版だけの設定です。')
})

it('speaks English when the language is English', () => {
  setLocale('en')
  const html = renderToStaticMarkup(<CaptureProtectionSection desktop enabled={false} onChange={() => undefined} />)
  expect(html).toContain('Hide the window from screenshots, recordings and screen sharing')
  expect(html).not.toMatch(/[぀-ヿ一-鿿]/u)
})
