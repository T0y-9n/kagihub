import { failureText } from '../i18n/failureText'
import { useEffect, useState } from 'react'
import { CheckCircle2, QrCode } from 'lucide-react'
import { encodeQr, qrToSvg } from '../core'
import type { VaultSession } from '../storage/vaultPersistence'
import { confirmUseOnlyDeviceEnrollment, createUseOnlyDeviceEnrollment,
  inspectUseOnlyDeviceEnrollment } from '../sync/useOnlyDeviceEnrollment'
import { bindUseOnlyFillOnUnlock } from '../sync/useOnlyFillBind'
import { QrScanner } from './QrScanner'
import { t } from '../i18n/index.ts'

export function UseOnlyDeviceEnrollment({ session }: { session: VaultSession }) {
  const owner = session.identity.role === 'owner'
  const [issued, setIssued] = useState<Awaited<ReturnType<typeof createUseOnlyDeviceEnrollment>> | null>(null)
  const [read, setRead] = useState<({ qr: string } & Awaited<ReturnType<typeof inspectUseOnlyDeviceEnrollment>>) | null>(null)
  const [scanning, setScanning] = useState(false)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const [registered, setRegistered] = useState(false)

  useEffect(() => {
    const expiresAt = read?.expiresAt ?? issued?.expiresAt
    if (!expiresAt) return
    const timer = window.setTimeout(() => {
      setIssued(null)
      setRead(null)
      setError(t('照合の有効期限が切れました。QR を表示し直してください。'))
    }, Math.max(0, expiresAt - Date.now()))
    return () => window.clearTimeout(timer)
  }, [issued, read])

  async function issue() {
    setBusy(true)
    setError('')
    try {
      setIssued(await createUseOnlyDeviceEnrollment(session))
      void bindUseOnlyFillOnUnlock(session).catch(() => undefined)
    } catch (caught) {
      setError(failureText(caught, t('照合用の QR を表示できませんでした。')))
    } finally {
      setBusy(false)
    }
  }

  async function confirm() {
    if (!read || busy) return
    setBusy(true)
    setError('')
    try {
      await confirmUseOnlyDeviceEnrollment(session, read.qr)
      setRead(null)
      setRegistered(true)
    } catch (caught) {
      setError(failureText(caught, t('端末を登録できませんでした。')))
    } finally {
      setBusy(false)
    }
  }

  return <div className="pairing-stage" aria-label={t('自動入力専用共有の端末照合')}>
    <h3>{t('自動入力専用共有の端末照合')}</h3>
    {owner
      ? !read && <button type="button" className="secondary wide" onClick={() => {
        setRegistered(false); setError(''); setScanning(true)
      }}><QrCode size={17} />{t('スタッフ端末の QR を読み取る')}</button>
      : <button type="button" className="secondary wide" disabled={busy} onClick={() => void issue()}>
        <QrCode size={17} />{issued ? t('この端末の QR を表示し直す') : t('この端末の照合用 QR を表示')}</button>}
    {issued && <>
      <div className="pairing-qr" aria-label={t('この端末の照合用 QR')} dangerouslySetInnerHTML={{
        __html: qrToSvg(encodeQr(issued.qr, { errorCorrection: 'M' }), { moduleSize: 4, quietZone: 4, title: t('端末照合') }),
      }} />
      <p>{t('管理者に QR を見せ、表示された番号を見比べてください。')}</p>
      <code>{issued.comparisonCode}</code>
    </>}
    {scanning && <QrScanner title={t('スタッフ端末の照合')} hint={t('スタッフ本人の端末に表示された QR を読み取ってください。')}
      onClose={() => setScanning(false)} onResult={async (qr) => {
        const details = await inspectUseOnlyDeviceEnrollment(session, qr)
        setRead({ qr, ...details })
        setScanning(false)
      }} />}
    {read && <>
      <p>{t('{userName}の端末「{deviceName}」と番号を見比べてください。', { userName: read.userName, deviceName: read.deviceName })}</p>
      <code>{read.comparisonCode}</code>
      <button type="button" className="primary wide" disabled={busy} onClick={() => void confirm()}>
        <CheckCircle2 size={17} />{t('一致')}</button>
      <button type="button" className="text-button" disabled={busy} onClick={() => setRead(null)}>{t('やめる')}</button>
    </>}
    {registered && <p role="status">{t('受取端末を登録しました。')}</p>}
    {error && <p role="alert" className="form-error">{error}</p>}
  </div>
}
