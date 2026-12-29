import { renderToStaticMarkup } from 'react-dom/server'
import { describe, expect, it } from 'vitest'
import { SecuritySettingsDialog } from './SecuritySettingsDialog'
import { TravelModeDialog } from './TravelModeDialog'

describe('travel mode dialog', () => {
  it('asks for the vault password before turning travel mode on', () => {
    const lifecycle = new AbortController()
    const html = renderToStaticMarkup(<TravelModeDialog on={false} onChanged={lifecycle.abort.bind(lifecycle)} onClose={lifecycle.abort.bind(lifecycle)} />)
    expect(html).toContain('aria-label="旅行モードを入にする"')
    expect(html).toContain('aria-label="旅行モードの前の金庫パスフレーズ"')
    expect(html).toContain('旅行に持っていく')
    expect(html).toContain('この端末だけ')
  })

  it('asks for the vault password again before turning travel mode off', () => {
    const lifecycle = new AbortController()
    const html = renderToStaticMarkup(<TravelModeDialog on onChanged={lifecycle.abort.bind(lifecycle)} onClose={lifecycle.abort.bind(lifecycle)} />)
    expect(html).toContain('aria-label="旅行モードを切にする"')
    expect(html).toContain('aria-label="旅行モードの前の金庫パスフレーズ"')
  })
})

describe('security settings entry', () => {
  it('shows the travel mode switch with its current state', () => {
    const lifecycle = new AbortController()
    const html = renderToStaticMarkup(<SecuritySettingsDialog entries={[]} value={5} onChange={lifecycle.abort.bind(lifecycle)} onClose={lifecycle.abort.bind(lifecycle)}
      onOpenEntry={lifecycle.abort.bind(lifecycle)} travelMode onTravelModeRequest={lifecycle.abort.bind(lifecycle)} />)
    expect(html).toContain('id="travel-mode-title"')
    expect(html).toContain('旅行モードを切にする')
  })
})
