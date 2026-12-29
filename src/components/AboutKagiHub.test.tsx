import { renderToStaticMarkup } from 'react-dom/server'
import { afterEach, expect, it } from 'vitest'
import { version } from '../../package.json'
import { setLocale } from '../i18n'
import { SecuritySettingsDialog } from './SecuritySettingsDialog'

afterEach(() => setLocale('ja'))
const render = () => renderToStaticMarkup(<SecuritySettingsDialog entries={[]} value={5} onChange={() => {}} onOpenEntry={() => {}} onClose={() => {}} />)

it.each(['ja', 'en'] as const)('shows the version, the copyright and the credit in the settings (%s)', language => {
  setLocale(language)
  const html = render()
  expect(html).toContain('id="settings-section-about"')
  expect(html).toContain(version)
  expect(html).toContain('Copyright (C) 2026 T0y-9n')
  expect(html).toContain('Based on KagiHub (鍵ハブ) by T0y-9n')
  expect(html).toContain('https://www.gnu.org/licenses/gpl-3.0.html')
})
