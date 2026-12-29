import { readFile } from 'node:fs/promises'
import { renderToStaticMarkup } from 'react-dom/server'
import { describe, expect, it } from 'vitest'
import type { EmergencyKitFacts } from '../features/security/emergencyKit'
import { EmergencyKitDialog, EmergencyKitSheet } from './EmergencyKitDialog'
import { SecuritySettingsDialog } from './SecuritySettingsDialog'

const facts: EmergencyKitFacts = {
  createdOn: '2026年12月2日', deviceName: '事務所の PC', role: 'Owner',
  spaces: ['個人の金庫', '共有の金庫'], syncHost: 'sync.example.test', keyFileName: '会社.kvkey', windowsHello: true,
}

describe('emergency kit sheet', () => {
  it('prints the safe facts and a blank for the passphrase written by hand', () => {
    const html = renderToStaticMarkup(<EmergencyKitSheet facts={facts} />)
    for (const text of ['鍵ハブ緊急キット', '2026年12月2日', '事務所の PC', '個人の金庫', '共有の金庫', 'sync.example.test', '会社.kvkey', 'Windows Hello']) {
      expect(html).toContain(text)
    }
    expect(html).toContain('aria-label="金庫パスフレーズを手で書く欄"')
    expect(html).toContain('新しい端末で開くとき')
    expect(html).toContain('パスフレーズを忘れたとき')
    expect(html).not.toContain('<input')
  })

  it('says the key file is in use even when its name is not known, and when there is no sync', () => {
    const html = renderToStaticMarkup(<EmergencyKitSheet facts={{ ...facts, keyFileName: null, syncHost: null, windowsHello: false }} />)
    expect(html).toContain('ファイル名はこの端末に記録されていません')
    expect(html).toContain('同期は使っていません')
    expect(html).toContain('使っていません（この端末）')
  })
})

describe('emergency kit dialog', () => {
  it('shows the sheet with a print button and an editable device name', () => {
    const lifecycle = new AbortController()
    const html = renderToStaticMarkup(<EmergencyKitDialog facts={facts} onClose={lifecycle.abort.bind(lifecycle)} />)
    expect(html).toContain('role="dialog"')
    expect(html).toContain('印刷・PDF に保存')
    expect(html).toContain('aria-label="緊急キットに載せる端末の名前"')
    expect(html).toContain('class="emergency-kit-sheet"')
  })
})

describe('emergency kit print rule', () => {
  it('hides everything except the kit when printing, only while the kit is open', async () => {
    const css = await readFile(new URL('../App.css', import.meta.url), 'utf8')
    const print = css.slice(css.indexOf('@media print'))
    expect(css).toContain('@media print')
    expect(print).toContain('body:has(> .emergency-kit-print) > :not(.emergency-kit-print)')
    expect(print).toContain('size: A4 portrait')
  })
})

describe('security settings entry', () => {
  it('offers to make the emergency kit', () => {
    const lifecycle = new AbortController()
    const html = renderToStaticMarkup(<SecuritySettingsDialog entries={[]} value={5} onChange={lifecycle.abort.bind(lifecycle)} onClose={lifecycle.abort.bind(lifecycle)}
      onOpenEntry={lifecycle.abort.bind(lifecycle)} onEmergencyKitRequest={lifecycle.abort.bind(lifecycle)} />)
    expect(html).toContain('id="emergency-kit-title"')
    expect(html).toContain('緊急キットを作る')
  })
})
