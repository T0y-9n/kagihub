import { PlugZap, X } from 'lucide-react'

import type { PendingAppPairing } from '../integrations/desktopAppPairing'
import { shownAppName } from '../integrations/shownAppName'
import { t } from '../i18n/index.ts'

export function AppPairingApprovalDialog({ pairing, busy, onDecision }: {
  pairing: PendingAppPairing
  busy: boolean
  onDecision: (approve: boolean) => void
}) {
  return <div className="modal-backdrop"><section className="modal" role="dialog" aria-modal="true" aria-label={t('アプリを金庫に接続')}>
    <div className="modal-header"><div><span className="eyebrow">{t('ローカルアプリ')}</span><h2>{t('{displayName}を金庫に接続しますか', { displayName: shownAppName(pairing.displayName) })}</h2></div><button type="button" className="icon-button" onClick={() => onDecision(false)} aria-label={t('拒否')} disabled={busy}><X /></button></div>
    <p>{t('接続を許可すると、このアプリ専用の接続鍵を発行します。金庫の資格情報はこの画面では渡しません。')}</p>
    <dl>
      <div><dt>{t('アプリ')}</dt><dd>{shownAppName(pairing.displayName)} ({pairing.appId})</dd></div>
      <div><dt>{t('実行ファイル')}</dt><dd className="mono">{pairing.binaryPath}</dd></div>
      <div><dt>SHA-256</dt><dd className="mono">{pairing.binarySha256.slice(0, 8)}…</dd></div>
    </dl>
    {pairing.code
      ? <><p className="mono pairing-code">{pairing.code.slice(0, 3)} {pairing.code.slice(3)}</p><p>{t('アプリに出ている番号と同じ時だけ、許可してください。')}</p></>
      : <p>{t('このアプリは番号を出せません。いま自分でつないだ時だけ、許可してください。')}</p>}
    <div className="modal-actions"><button type="button" className="secondary" onClick={() => onDecision(false)} disabled={busy}>{t('拒否')}</button><button type="button" className="primary" onClick={() => onDecision(true)} disabled={busy}><PlugZap size={17} />{busy ? t('処理中…') : t('接続を許可')}</button></div>
  </section></div>
}
