import { renderToStaticMarkup } from 'react-dom/server'
import { expect, it } from 'vitest'
import { SecuritySettingsDialog } from './SecuritySettingsDialog'

// The Windows passkey switch must be reachable from the top bar's Security screen, not only from the
// bottom bar's "Autofill and keys" menu, where it is hard to find.
it('offers the Windows passkey settings inside the security settings window on the desktop', () => {
  const html = renderToStaticMarkup(<SecuritySettingsDialog entries={[]} value={5} onChange={() => {}} onOpenEntry={() => {}} onClose={() => {}}
    onWindowsPasskeyRequest={() => {}} />)
  expect(html).toContain('Windows のパスキー')
  expect(html).toContain('Windows のパスキーの設定を開く')
})

it('hides the Windows passkey settings where the app cannot register a provider', () => {
  const html = renderToStaticMarkup(<SecuritySettingsDialog entries={[]} value={5} onChange={() => {}} onOpenEntry={() => {}} onClose={() => {}} />)
  expect(html).not.toContain('Windows のパスキー')
})
