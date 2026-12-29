import { renderToStaticMarkup } from 'react-dom/server'
import { expect, it } from 'vitest'
import { MyNumberCardReaderError } from '../features/security/myNumberCardUnlock'
import { JPKI_READER_LIST_URL, MyNumberCardErrorMessage, MyNumberCardReaderHelp, SONY_NFC_PORT_SOFTWARE_URL } from './MyNumberCardReaderHelp'

it('points to the official reader list and the Sony driver when no reader is found', () => {
  const html = renderToStaticMarkup(<MyNumberCardReaderHelp error={new MyNumberCardReaderError('NO_READER')} />)
  expect(html).toContain(`href="${JPKI_READER_LIST_URL}"`)
  expect(html).toContain(`href="${SONY_NFC_PORT_SOFTWARE_URL}"`)
  expect(html).toContain('target="_blank"')
})

it('stays out of the way for every other card error', () => {
  for (const code of ['NO_CARD', 'NOT_JPKI', 'PIN_WRONG', 'PIN_LOCKED', 'UNSUPPORTED', 'CARD_ERROR'] as const) {
    expect(renderToStaticMarkup(<MyNumberCardReaderHelp error={new MyNumberCardReaderError(code)} />)).toBe('')
  }
  expect(renderToStaticMarkup(<MyNumberCardReaderHelp error={new Error('x')} />)).toBe('')
  expect(renderToStaticMarkup(<MyNumberCardReaderHelp error={null} />)).toBe('')
})

it('shows only the yellow warning when one PIN attempt remains', () => {
  const error = new MyNumberCardReaderError('PIN_LAST_ATTEMPT')
  const html = renderToStaticMarkup(<MyNumberCardErrorMessage message={error.message} error={error} />)
  expect(html).toContain('class="breach-result warning"')
  expect(html).toContain('カードの暗証番号はあと 1 回で使えなくなるため、カードでは開きません。パスフレーズと key ファイルで開けます')
  expect(html).not.toContain('form-error')
})

it('links only to the official pages', () => {
  expect(JPKI_READER_LIST_URL).toBe('https://www.jpki.go.jp/prepare/reader_writer.html')
  expect(SONY_NFC_PORT_SOFTWARE_URL).toBe('https://www.sony.co.jp/Products/felica/consumer/support/download/nfcportsoftware.html')
})
