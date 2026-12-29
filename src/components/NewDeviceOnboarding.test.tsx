import { renderToStaticMarkup } from 'react-dom/server'
import { expect, it } from 'vitest'
import { NewDeviceOnboarding } from './NewDeviceOnboarding'

// The camera reader is already on this screen (QrScanner). The note under it must not tell the person
// that reading the QR by camera is still to come, or they will not try the button above it.
it('端末の追加の画面は、QRの読取の入口を出し、カメラの読取を「後続対応」と書かない', () => {
  const html = renderToStaticMarkup(<NewDeviceOnboarding onComplete={() => {}} onBack={() => {}} />)
  expect(html).toContain('元の端末に表示されたQRを読み取る')
  expect(html).not.toContain('後続対応')
  expect(html).toContain('QR')
  expect(html).not.toMatch(/一回限りのJSONを読み込みます。</u)
})
