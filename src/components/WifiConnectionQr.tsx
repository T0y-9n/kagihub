import { QrCode } from 'lucide-react'
import { useEffect, useState } from 'react'
import { encodeQr, qrToSvg } from '../core/qr'
import { wifiConnectionPayload, wifiConnectionQrState } from '../features/vault/wifiConnectionQr'
import type { FieldReferenceOptions } from '../features/vault/fieldReferences'
import type { VaultEntry } from '../features/vault/types'
import { t } from '../i18n'

const QR_VISIBLE_MS = 30_000

export function WifiConnectionQrSection({ entry, allEntries, canUseReference }: {
  entry: VaultEntry
  allEntries: readonly VaultEntry[]
  canUseReference?: FieldReferenceOptions['canUse']
}) {
  const [svg, setSvg] = useState<string | null>(null)
  const [error, setError] = useState('')
  const references = { entries: allEntries, canUse: canUseReference }
  const state = wifiConnectionQrState(entry, references)

  useEffect(() => {
    setSvg(null)
    setError('')
  }, [allEntries, canUseReference, entry.id, entry.updatedAt])

  useEffect(() => {
    if (!svg) return
    const timer = window.setTimeout(() => setSvg(null), QR_VISIBLE_MS)
    return () => window.clearTimeout(timer)
  }, [svg])

  if (entry.kind !== 'wifi' || state === 'unavailable') return null
  if (state === 'unsupported') return <section className="detail-section wifi-connection-qr-section">
    <h3>{t('Wi-Fiへ接続')}</h3>
    <p className="wifi-connection-qr-message">{t('この方式は QR で接続できません')}</p>
  </section>

  const reveal = () => {
    if (svg) { setSvg(null); return }
    const payload = wifiConnectionPayload(entry, references)
    if (!payload) { setError(t('接続用の QR を作れませんでした')); return }
    try {
      const symbol = encodeQr(payload, { errorCorrection: 'M' })
      setSvg(qrToSvg(symbol, { moduleSize: 5, quietZone: 4, title: t('Wi-Fi接続用QR') }))
      setError('')
    } catch {
      setSvg(null)
      setError(t('接続用の QR を作れませんでした'))
    }
  }

  return <section className="detail-section wifi-connection-qr-section">
    <h3>{t('Wi-Fiへ接続')}</h3>
    <button type="button" className="secondary" data-wifi-qr-reveal onClick={reveal}><QrCode size={16} />
      {svg ? t('接続用の QR を隠す') : t('接続用の QR を出す')}</button>
    {svg && <><img className="wifi-connection-qr-visual" src={`data:image/svg+xml;charset=utf-8,${encodeURIComponent(svg)}`}
      alt={t('Wi-Fi接続用QR')} aria-label={t('Wi-Fi接続用QR')} /><p className="wifi-connection-qr-message" role="status">{t('この QR は30秒後に消えます')}</p></>}
    {error && <p className="form-error" role="alert">{error}</p>}
  </section>
}
