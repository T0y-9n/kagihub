import type { DesktopProbeApproval } from '../integrations/desktopSshProbe'
import { t } from '../i18n/index.ts'

export function SshProbeApprovalDialog({ approval, entryTitle, busy, onDecision }: {
  approval: DesktopProbeApproval
  entryTitle: string | undefined
  busy: boolean
  onDecision: (approve: boolean) => void
}) {
  const https = 'url' in approval
  const env = 'program' in approval
  return <div className="modal-backdrop">
    <section className="modal" role="dialog" aria-modal="true" aria-labelledby="ssh-probe-title"
      onKeyDown={event => {
        if (event.key === 'Escape' && !busy) {
          event.stopPropagation()
          onDecision(false)
        }
      }}>
      <div className="modal-header"><h2 id="ssh-probe-title">
        {env ? t('固定コマンドの実行を許可しますか')
          : https ? t('HTTPS の読み取り試験を許可しますか') : t('SSH の接続試験を許可しますか')}
      </h2></div>
      <dl>
        <div><dt>{t('依頼元')}</dt><dd>{approval.requests[0]?.requester === 'key-vault-cli' ? 'KagiHub CLI' : approval.requests[0]?.requester}</dd></div>
        {env ? <>
          <div><dt>{t('実行ファイル')}</dt><dd className="mono">{approval.program}</dd></div>
          <div><dt>{t('引数')}</dt><dd className="mono">{approval.args.length ? JSON.stringify(approval.args) : t('なし')}</dd></div>
          <div><dt>{t('用途')}</dt><dd>{approval.purpose}</dd></div>
          <div><dt>{t('環境変数の名前')}</dt><dd className="mono">{approval.environmentName}</dd></div>
          <div><dt>{t('実行ファイルの SHA-256')}</dt><dd className="mono">{approval.programSha256}</dd></div>
        </> : <div><dt>{t('接続先')}</dt><dd className="mono">{https ? approval.url : `${approval.user}@${approval.host}:${approval.port}`}</dd></div>}
        {!https && !env && <>
          <div><dt>{t('認証に使う鍵の指紋')}</dt><dd className="mono">{approval.keyFingerprint}</dd></div>
          <div><dt>{t('サーバーの鍵の指紋')}</dt><dd className="mono">{approval.hostKeyFingerprint}</dd></div>
        </>}
        <div><dt>{t('金庫の項目')}</dt><dd>{entryTitle ?? t('登録した個人項目が見つかりません')}</dd></div>
        {!env && <div><dt>{t('操作')}</dt><dd>{https ? t('GET で一回読み取る') : t('接続確認を一回行う')}</dd></div>}
      </dl>
      <div className="modal-actions">
        <button type="button" className="secondary" autoFocus disabled={busy} onClick={() => onDecision(false)}>{t('拒否')}</button>
        <button type="button" className="primary" disabled={busy || !entryTitle} onClick={() => onDecision(true)}>
          {busy ? t('処理中…') : env ? t('一回だけ実行を許可') : t('接続試験を許可')}
        </button>
      </div>
    </section>
  </div>
}
