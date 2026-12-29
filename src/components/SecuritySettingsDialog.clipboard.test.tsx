import { renderToStaticMarkup } from 'react-dom/server'
import { expect, it } from 'vitest'
import { SecuritySettingsDialog } from './SecuritySettingsDialog'

function selectOf(html: string, label: string): string {
  const found = (html.match(/<select[^>]*>[\s\S]*?<\/select>/gu) ?? []).find(select => select.includes(`aria-label="${label}"`))
  if (!found) throw new Error(`選び欄「${label}」が画面にありません`)
  return found
}

it('offers the clipboard clear delay as one choice inside the security settings window', () => {
  const html = renderToStaticMarkup(<SecuritySettingsDialog entries={[]} value={5} onChange={() => {}} onOpenEntry={() => {}} onClose={() => {}}
    clipboardClear={60} onClipboardClearChange={() => {}} />)
  const select = selectOf(html, 'クリップボードを消すまでの時間')
  const options = [...select.matchAll(/<option[^>]*>([^<]*)<\/option>/gu)].map(match => match[1])
  expect(options).toEqual(['10秒', '20秒', '30秒（既定）', '60秒', '90秒', '消さない'])
  expect(select).toMatch(/<option[^>]*value="60"[^>]*selected=""/u)
  expect(html).toContain('写したパスワード')
})

it('hides the choice when the caller cannot save it', () => {
  const html = renderToStaticMarkup(<SecuritySettingsDialog entries={[]} value={5} onChange={() => {}} onOpenEntry={() => {}} onClose={() => {}} />)
  expect(html).not.toContain('クリップボードを消すまでの時間')
})
