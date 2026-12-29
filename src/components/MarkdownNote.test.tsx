import { renderToStaticMarkup } from 'react-dom/server'
import { expect, it } from 'vitest'
import { MarkdownNote } from './MarkdownNote'

function getByRole(markup: string, role: 'button' | 'link', name: string): string {
  const tag = role === 'button' ? 'button' : 'a'
  const candidates = markup.match(new RegExp(`<${tag}\\b[^>]*>.*?</${tag}>`, 'gu')) ?? []
  const found = candidates.find(candidate => candidate.includes(`aria-label="${name}"`))
  if (!found) throw new Error(`${role}「${name}」が見つかりません。`)
  return found
}

it('shows formatted notes with named controls and a visible destination', () => {
  const markup = renderToStaticMarkup(<MarkdownNote label="メモ" value={'# 見出し\n[資料](https://docs.example.test/guide)'} />)

  expect(getByRole(markup, 'button', 'メモを書式なしで見る')).toContain('書式なしで見る')
  expect(getByRole(markup, 'link', '資料（https://docs.example.test/guide）を開く')).toContain('https://docs.example.test/guide')
  expect(markup).toContain('<h4>見出し</h4>')
})

it('renders HTML tags as text and never creates an unsafe link', () => {
  const markup = renderToStaticMarkup(<MarkdownNote label="本文" value={'<img src=x> [危険](data:text/plain,hello)'} />)

  expect(markup).toContain('&lt;img src=x&gt;')
  expect(markup).toContain('[危険](data:text/plain,hello)')
  expect(markup).not.toContain('<img')
  expect(markup).not.toContain('<a')
})

it('keeps the existing copy action for a note body', () => {
  const markup = renderToStaticMarkup(<MarkdownNote label="本文" value="持ち物" copyable />)

  expect(getByRole(markup, 'button', '本文をコピー')).toContain('コピー')
})

it('shows task marks as read-only checkboxes and hides the bracket text', () => {
  const markup = renderToStaticMarkup(<MarkdownNote label="メモ" value={'- [ ] 鍵を返す\n- [x] 合鍵を作る'} />)
  const boxes = markup.match(/<span\b[^>]*role="checkbox"[^>]*>/gu) ?? []

  expect(boxes).toHaveLength(2)
  expect(boxes[0]).toContain('aria-checked="false"')
  expect(boxes[0]).toContain('aria-readonly="true"')
  expect(boxes[0]).toContain('aria-label="鍵を返す"')
  expect(boxes[1]).toContain('aria-checked="true"')
  expect(boxes[1]).toContain('aria-label="合鍵を作る"')
  expect(boxes.join('')).not.toContain('tabindex')
  expect(markup).not.toContain('[ ]')
  expect(markup).not.toContain('[x]')
  expect(markup).not.toContain('<input')
})

it('shows a mailto link with its address and leaves a multi-address mailto as text', () => {
  const markup = renderToStaticMarkup(<MarkdownNote label="メモ" value={'[窓口](mailto:desk@example.test) [皆](mailto:a@example.test,b@example.test)'} />)

  expect(getByRole(markup, 'link', '窓口（mailto:desk@example.test）を開く')).toContain('href="mailto:desk@example.test"')
  expect(markup).toContain('[皆](mailto:a@example.test,b@example.test)')
  expect(markup.match(/<a\b/gu)).toHaveLength(1)
})
