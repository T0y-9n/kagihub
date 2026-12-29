import { failureText } from '../i18n/failureText'
import { Camera, ImageUp, X } from 'lucide-react'
import { useEffect, useRef, useState } from 'react'
import { readQrFromFile, startCameraScan, type CameraScan } from '../features/qr/qrScanner'
import { t } from '../i18n'

/**
 * One QR reader used by both the recovery sheet and device pairing.
 * Camera first (when available), image file as the fallback.
 */
export function QrScanner({ title, hint, onResult, onClose }: {
  title: string
  hint: string
  onResult: (text: string) => void | Promise<void>
  onClose: () => void
}) {
  const video = useRef<HTMLVideoElement>(null)
  const [cameraError, setCameraError] = useState('')
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)

  useEffect(() => {
    let scan: CameraScan | null = null
    let cancelled = false
    if (!video.current) return
    startCameraScan(video.current, deliver)
      .then((started) => { if (cancelled) started.stop(); else scan = started })
      .catch((caught) => setCameraError(failureText(caught, t('カメラを開けませんでした。画像ファイルから読み取ってください。'))))
    return () => { cancelled = true; scan?.stop() }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [])

  // Rethrows so the camera scan keeps running after a rejected payload (the error stays visible until the next attempt).
  const deliver = async (text: string) => {
    setBusy(true); setError('')
    try { await onResult(text) }
    catch (caught) { setError(failureText(caught, t('QRコードの内容を処理できませんでした。'))); throw caught }
    finally { setBusy(false) }
  }
  const pick = async (file?: File) => {
    if (!file) return
    setBusy(true); setError('')
    try { await deliver(await readQrFromFile(file)) }
    catch (caught) { setError((previous) => previous || (failureText(caught, t('画像を読めませんでした。')))) }
    finally { setBusy(false) }
  }

  return <div className="modal-backdrop"><section className="modal qr-scanner" role="dialog" aria-modal="true" aria-label={title}>
    <div className="modal-header"><div><span className="eyebrow">{t('QR読み取り')}</span><h2>{title}</h2></div><button type="button" className="icon-button" data-escape-closes onClick={onClose} aria-label={t('閉じる')}><X /></button></div>
    <p className="dialog-lead">{hint}</p>
    <div className="qr-viewfinder">{cameraError ? <div className="qr-camera-off"><Camera /><span>{cameraError}</span></div> : <video ref={video} autoPlay muted playsInline aria-label={t('カメラ映像')} />}<div className="qr-frame" aria-hidden="true" /></div>
    <label className="secondary wide qr-file"><ImageUp size={17} />{busy ? t('読み取り中…') : t('画像ファイルから読み取る')}<input type="file" accept="image/*" capture="environment" disabled={busy} onChange={(event) => { void pick(event.target.files?.[0]); event.target.value = '' }} /></label>
    {error && <p className="form-error" role="alert">{error}</p>}
    <p className="local-note">{t('読み取った内容はこの端末内でのみ処理されます。')}</p>
  </section></div>
}
