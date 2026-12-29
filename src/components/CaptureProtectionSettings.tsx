import { isTauri } from '@tauri-apps/api/core'
import { useState } from 'react'
import { applyCaptureProtection } from '../desktop/captureProtection'
import { DEFAULT_CAPTURE_PROTECTION, readCaptureProtection, saveCaptureProtection } from '../features/security/captureProtection'
import { t } from '../i18n'

/** The capture protection section as drawn; state and side effects live in CaptureProtectionSettings. */
export function CaptureProtectionSection({ desktop, enabled, error, onChange }: { desktop: boolean; enabled: boolean; error?: string; onChange: (enabled: boolean) => void }) {
  return <section className="capture-protection-settings" aria-labelledby="capture-protection-title">
    <h3 id="capture-protection-title">{t('画面の撮影から隠す')}</h3>
    {desktop ? <>
      <label><input type="checkbox" aria-label={t('画面の撮影・録画・共有から窓を隠す')} checked={enabled} onChange={event => onChange(event.target.checked)} />
        <span><strong>{t('画面の撮影・録画・共有から窓を隠す')}</strong><small>{t('スクリーンショット・録画・Web 会議の画面共有に、鍵の画面も含めて鍵ハブの窓が映らないようにします。この端末だけの設定です。')}</small></span></label>
      {!enabled && <p role="note">{t('切っている間は、画面共有・録画・スクリーンショットに金庫の中身が映ります。')}</p>}
      {error && <p className="breach-error" role="alert">{error}</p>}
    </> : <p>{t('デスクトップ版だけの設定です。')}</p>}
  </section>
}

export function CaptureProtectionSettings() {
  const desktop = isTauri()
  const [enabled, setEnabled] = useState(() => {
    try { return readCaptureProtection() } catch { return DEFAULT_CAPTURE_PROTECTION }
  })
  const [error, setError] = useState('')
  const change = (next: boolean) => {
    setError('')
    try { saveCaptureProtection(next) } catch { setError(t('この端末に設定を保存できませんでした。')); return }
    setEnabled(next)
    void applyCaptureProtection(next).catch(() => {
      setError(t('窓の撮影の設定を Windows に渡せませんでした。'))
      setEnabled(!next)
      try { saveCaptureProtection(!next) } catch { /* The error above is already shown. */ }
    })
  }
  return <CaptureProtectionSection desktop={desktop} enabled={enabled} error={error} onChange={change} />
}
