import { Smartphone } from 'lucide-react'
import { encodeQr, qrToSvg } from '../core/qr'
import { t } from '../i18n'

/** Turns the card-box QR text into an <img> source (the text carries the box key, so it is never put in a URL). */
export function phoneCardQrImage(text: string): string {
  const svg = qrToSvg(encodeQr(text, { errorCorrection: 'M' }), { moduleSize: 4, quietZone: 4, title: t('iPhone でカードを読むための QR') })
  return `data:image/svg+xml;charset=utf-8,${encodeURIComponent(svg)}`
}

/** What the PC shows while an iPhone reads the My Number card for it (features/security/phoneCardReader.ts). */
export function PhoneCardQr({ image, onCancel }: { image: string; onCancel: () => void }) {
  return <div className="phone-card-qr" role="group" aria-label={t('iPhone でカードを読む')}>
    <img src={image} alt={t('iPhone でカードを読むための QR')} width={232} height={232} />
    <p role="status"><Smartphone size={16} aria-hidden="true" /> {t('iPhone の鍵ハブでこの QR を読み、カードを iPhone の上に当ててください。暗証番号は iPhone で入れます。3 分で消えます。')}</p>
    <button type="button" className="secondary" onClick={onCancel}>{t('やめる')}</button>
  </div>
}
