import { ShieldCheck, X } from 'lucide-react'
import { useEffect, useRef } from 'react'
import type { AgentSignRequest, AgentStatus } from '../features/ssh/sshAgent'
import { t, tKey } from '../i18n/index.ts'
import { nativeText } from '../i18n/nativeText'

const signatureLabels: Record<AgentSignRequest['processSignature'], string> = {
  valid: tKey('署名を確認済み'),
  unsigned: tKey('署名なし'),
  unverified: tKey('署名を検証できません'),
  unavailable: tKey('署名の状態は不明'),
}

export function SshAgentDialog({ enabled, status, onChange, onClose }: {
  enabled: boolean
  status: AgentStatus
  onChange: (enabled: boolean) => void
  onClose: () => void
}) {
  const dialog = useRef<HTMLDialogElement>(null)
  useEffect(() => { if (dialog.current && !dialog.current.open) dialog.current.showModal() }, [])
  return <dialog ref={dialog} className="modal" aria-labelledby="ssh-agent-settings-title" onCancel={event => { event.preventDefault(); onClose() }}>
    <div className="modal-header"><h2 id="ssh-agent-settings-title">{t('SSH agent の設定')}</h2><button type="button" className="icon-button" onClick={onClose} aria-label={t('SSH agent の設定を閉じる')}><X /></button></div>
    <div className="safety-callout"><ShieldCheck /><p><strong>{t('鍵を使うたびに確認します')}</strong>{t('秘密鍵は金庫を開いた頁から出ません。Rust は公開鍵・署名するデータ・署名結果だけを運びます。')}</p></div>
    <label className="lock-with-computer"><input type="checkbox" checked={enabled} onChange={event => onChange(event.target.checked)} /><span><strong>{t('Windows の OpenSSH から鍵ハブの鍵を使う')}</strong><small>{t('既定は切です。この端末だけの設定です。')}</small></span></label>
    <p className={status.pipeConflict ? 'form-error' : ''} role="status">{nativeText(status.message)}</p>
    {status.pipeConflict && <p>{t('Windows の ssh-agent サービスが同じ名前付きパイプを持っています。鍵ハブは待たず、サービスの設定も変えません。')}</p>}
    <div className="modal-actions"><button type="button" className="primary" onClick={onClose}>{t('閉じる')}</button></div>
  </dialog>
}

export function SshAgentApprovalDialog({ request, onAllow, onDeny }: {
  request: AgentSignRequest
  onAllow: () => void
  onDeny: () => void
}) {
  const dialog = useRef<HTMLDialogElement>(null)
  const signature = request.processSignature ?? 'unavailable'
  const onDenyRef = useRef(onDeny)
  onDenyRef.current = onDeny
  useEffect(() => {
    if (dialog.current && !dialog.current.open) dialog.current.showModal()
    const timer = window.setTimeout(() => onDenyRef.current(), 29_000)
    return () => window.clearTimeout(timer)
  }, [request.requestId])
  return <dialog ref={dialog} className="modal" aria-labelledby="ssh-agent-approval-title" onCancel={event => { event.preventDefault(); onDeny() }}>
    <div className="modal-header"><h2 id="ssh-agent-approval-title">{t('SSH の署名を許しますか')}</h2></div>
    <p><strong>{request.processName}</strong>{t(' が ')}<strong>{request.keyTitle}</strong>{t(' を使おうとしています。')}</p>
    <dl className="ssh-approval-source">
      <dt>{t('実行ファイル')}</dt>
      <dd>{request.processPath ? <code dir="ltr">{request.processPath}</code> : t('取得できません')}</dd>
      <dt>{t('ファイルの署名')}</dt>
      <dd><span className="ssh-approval-signature" data-signature={signature}>{t(signatureLabels[signature])}</span></dd>
    </dl>
    <p>{t('30秒以内に選ばない時は断ります。')}</p>
    <div className="modal-actions"><button type="button" className="secondary" aria-label={t('{processName}による{keyTitle}の使用を断る', { processName: request.processName, keyTitle: request.keyTitle })} onClick={onDeny}>{t('断る')}</button><button type="button" className="primary" aria-label={t('{processName}による{keyTitle}の使用を許す', { processName: request.processName, keyTitle: request.keyTitle })} onClick={onAllow}>{t('許す')}</button></div>
  </dialog>
}
