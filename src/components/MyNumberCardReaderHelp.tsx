import { MyNumberCardReaderError } from '../features/security/myNumberCardUnlock'
import { t } from '../i18n'
import { SiteLink } from './SiteLink'

/** The official list of IC card readers that work with the My Number card (Japanese public key infrastructure). */
export const JPKI_READER_LIST_URL = 'https://www.jpki.go.jp/prepare/reader_writer.html'
/** Sony's driver package for the RC-S300 / PaSoRi readers on Windows. */
export const SONY_NFC_PORT_SOFTWARE_URL = 'https://www.sony.co.jp/Products/felica/consumer/support/download/nfcportsoftware.html'

export function MyNumberCardErrorMessage({ message, error }: { message: string; error: unknown }) {
  if (!message) return null
  const currentError = error instanceof Error && message === error.message ? error : null
  if (currentError instanceof MyNumberCardReaderError && currentError.code === 'PIN_LAST_ATTEMPT') {
    return <p className="breach-result warning" role="alert">{message}</p>
  }
  return <>
    <p className="form-error" role="alert">{message}</p>
    <MyNumberCardReaderHelp error={currentError} />
  </>
}

/**
 * Shown under a My Number card error when Windows sees no reader (no reader plugged in, no driver, or the
 * Smart Card service stopped). It links to the official pages rather than bundling a driver, so the reader
 * maker's current driver is always the one installed.
 */
export function MyNumberCardReaderHelp({ error }: { error: unknown }) {
  if (!(error instanceof MyNumberCardReaderError) || error.code !== 'NO_READER') return null
  return <div className="my-number-card-reader-help">
    <p>{t('IC カードの読み取り機を PC に直接つなぎ、ドライバーが入っているかを確かめてください。')}</p>
    <ul>
      <li><SiteLink url={JPKI_READER_LIST_URL}>{t('使える読み取り機の一覧（公的個人認証サービス）')}</SiteLink></li>
      <li><SiteLink url={SONY_NFC_PORT_SOFTWARE_URL}>{t('Sony の読み取り機（RC-S300 など）のドライバー')}</SiteLink></li>
    </ul>
  </div>
}
