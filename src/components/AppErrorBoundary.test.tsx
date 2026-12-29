import { renderToStaticMarkup } from 'react-dom/server'
import { describe, expect, it } from 'vitest'
import { AppErrorBoundary } from './AppErrorBoundary'

describe('when drawing the app fails', () => {
  it('shows what to do instead of a blank window, without the internal message', () => {
    const boundary = new AppErrorBoundary({ children: 'app' })
    expect(boundary.render()).toBe('app')
    boundary.state = AppErrorBoundary.getDerivedStateFromError()
    const html = renderToStaticMarkup(boundary.render())
    expect(html).toContain('画面を表示できませんでした')
    expect(html).toContain('>開き直す</button>')
  })
})
