import { readFileSync } from 'node:fs'
import { renderToStaticMarkup } from 'react-dom/server'
import { describe, expect, it } from 'vitest'
import { SenderErrorBanner } from './SenderErrorBanner'

// In the desktop app the sender notice was a white, full-width, position:fixed strip at bottom:0 with
// z-index 10, so it lay over the quick-actions bar and the bottom bar looked empty (the browser never
// sends, so its bar stayed visible).
describe('CodeWorks sender notice', () => {
  it('in the bar it is plain text in the flow, not a strip laid over the page', () => {
    const html = renderToStaticMarkup(<SenderErrorBanner error="network" placement="bar" />)
    expect(html).toContain('連絡用サーバーへの状態送信')
    expect(html).toContain('role="status"')
    expect(html).not.toContain('position:fixed')
  })

  it('says nothing to a person who never connected CodeWorks', () => {
    expect(renderToStaticMarkup(<SenderErrorBanner error="unset" placement="bar" />)).toBe('')
    expect(renderToStaticMarkup(<SenderErrorBanner error="unset" placement="overlay" />)).toBe('')
  })

  it('shows nothing when there is no error', () => {
    expect(renderToStaticMarkup(<SenderErrorBanner error={null} placement="bar" />)).toBe('')
  })

  it('the unlocked screen puts the notice inside the quick-actions bar and nowhere else', () => {
    const app = readFileSync(new URL('../App.tsx', import.meta.url), 'utf8')
    const shell = app.slice(app.indexOf("<div className={`app-shell mode-${mode}`}>"))
    const barStart = shell.indexOf('<aside id="vault-quick-actions"')
    expect(barStart).toBeGreaterThanOrEqual(0)
    const barEnd = shell.indexOf('</aside>', barStart)
    expect(barEnd).toBeGreaterThan(barStart)
    const bar = shell.slice(barStart, barEnd)
    expect(bar).toContain('<SenderErrorBanner')
    expect(bar).toContain('placement="bar"')
    expect(shell.split('<SenderErrorBanner').length - 1).toBe(1)
  })
})
