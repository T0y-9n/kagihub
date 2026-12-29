import { t, tKey } from '../i18n'

const SENDER_ERROR_LABELS: Record<string, string> = { certificate: tKey('証明書の確認に失敗しました'), dns: tKey('名前を解決できません'), network: tKey('通信できません'), unauthorized: tKey('認証できません'), clock: tKey('時刻が合いません'), rate_limit: tKey('送信回数が制限されています'), redirect: tKey('転送先は使えません'), unset: tKey('設定されていません'), unreadable: tKey('設定を読み取れません'), storage_error: tKey('設定を読み取れません'), invalid_url: tKey('URLが不正です'), server: tKey('サーバーが受け付けません'), response_too_large: tKey('頼みの一覧が大きすぎます'), requests_unauthorized: tKey('頼みの一覧を読めません（認証できません）'), requests_certificate: tKey('頼みの一覧を読めません（証明書を確認できません）'), requests_unavailable: tKey('頼みの一覧を読めません（通信または応答の異常）'), requests_too_large: tKey('頼みの一覧を読めません（応答が大きすぎます）'), heartbeat_missing: tKey('状態の確認に応答がありません'), unavailable: tKey('状態の送信機能を利用できません') }

// The status sender's last failure. On the lock screen it floats at the bottom of the window;
// in the unlocked screen it sits at the start of the quick-actions bar, in the flow, so it never
// covers the bar's buttons (a fixed strip would hide the whole bar in the desktop app).
export function SenderErrorBanner({ error, placement }: { error: string | null; placement: 'overlay' | 'bar' }) {
  // Most people never set up status sending; for them there is nothing to report.
  if (!error || error === 'unset') return null
  const text = `${t('連絡用サーバーへの状態送信:')} ${t(SENDER_ERROR_LABELS[error] ?? tKey('送信できません'))}`
  if (placement === 'bar') return <span role="status" className="sender-error" title={text}>{text}</span>
  return <p role="status" style={{ position: 'fixed', bottom: 0, left: 0, right: 0, zIndex: 10, background: '#fff', color: '#222', padding: '0.5rem', margin: 0 }}>{text}</p>
}
