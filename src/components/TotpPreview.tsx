import { useCopied } from './useCopied'
import { Check, Copy } from 'lucide-react'
import { useContext, useEffect, useState } from 'react'
import { formatTotpCode, generateTotp, otpTypeFromField, totpConfigFromField } from '../core/totp'
import { copySecret } from '../features/security/clipboardGuard'
import { EntryUseContext } from './entryUseContext'
import { t } from '../i18n'

/**
 * Live RFC 6238 code for one `otp-secret` field: current code, seconds left,
 * and a copy button. The secret itself is never rendered here.
 */
export function TotpPreview({ uri, onCopied }: { uri: string; /** Told after a copy (the activity log notes the kind, not the code). */ onCopied?: () => void }) {
  const otpType = otpTypeFromField(uri)
  const [state, setState] = useState<{ code: string; remaining: number; period: number } | { error: string } | null>(null)
  const { copied, failed, copy: runCopy } = useCopied()
  const onUsed = useContext(EntryUseContext)
  useEffect(() => {
    let cancelled = false
    if (otpType !== 'totp') return
    const config = (() => { try { return totpConfigFromField(uri) } catch { return null } })()
    if (!config) {
      const timer = window.setTimeout(() => setState({ error: t('TOTPの設定を読めません。') }), 0)
      return () => window.clearTimeout(timer)
    }
    const tick = async () => {
      try {
        const next = await generateTotp(config)
        if (!cancelled) setState({ code: next.code, remaining: next.remainingSeconds, period: next.period })
      } catch {
        if (!cancelled) setState({ error: t('コードを生成できません。') })
      }
    }
    void tick()
    const timer = window.setInterval(() => { void tick() }, 1000)
    return () => { cancelled = true; window.clearInterval(timer) }
  }, [uri, otpType])
  if (otpType === 'hotp') return <span className="totp-preview" aria-live="polite">{t('HOTPとして保持済み')}</span>
  if (otpType === null) return <span className="totp-preview form-error" role="alert">{t('ワンタイムの設定を読めません。')}</span>
  if (!state) return <span className="totp-preview" aria-live="polite">{t('コードを計算中…')}</span>
  if ('error' in state) return <span className="totp-preview form-error" role="alert">{state.error}</span>
  const copy = async () => {
    if (!await runCopy(() => copySecret(state.code))) return
    onUsed?.()
    onCopied?.()
  }
  return <span className="totp-preview">
    <code className="totp-code" aria-live="polite">{formatTotpCode(state.code)}</code>
    <span className="totp-remaining">{t('残り {remaining} 秒', { remaining: state.remaining })}</span>
    <button type="button" className="icon-button" onClick={() => { void copy() }} aria-label={t('ワンタイムコードをコピー')}>{copied ? <Check size={15} /> : <Copy size={15} />}</button>
    {failed && <small className="form-error" role="alert">{t('コピーできませんでした。')}</small>}
  </span>
}
