import { useEffect, useState } from 'react'
import { shownSpacePath } from '../i18n/spacePath.ts'
import type { AppHandoffSelection } from '../integrations/desktopAppHandoff'
import { shownAppName } from '../integrations/shownAppName'
import { t } from '../i18n/index.ts'

/** Remounted for every request, and not ready at once, so a click meant for the previous window signs nothing. */
function AppSignatureDialog({ selection, signature: { appId, message, executable }, onSelect, onDismiss }: {
  selection: AppHandoffSelection
  signature: NonNullable<AppHandoffSelection['signature']>
  onSelect: (credentialId: string) => void
  onDismiss?: () => void
}) {
  const [ready, setReady] = useState(false)
  useEffect(() => {
    const timer = window.setTimeout(() => setReady(true), 1000)
    return () => window.clearTimeout(timer)
  }, [])
  return <div className="modal-backdrop">
    <section className="modal app-delivery-dialog" role="dialog" aria-modal="true" aria-label={t('アプリの署名の承認')}>
      <div className="modal-header"><div><span className="eyebrow">{t('鍵ハブ')}</span><h2>{t('{displayName}がこの文への署名を求めています', { displayName: shownAppName(selection.displayName) })}</h2></div></div>
      <p className="dialog-lead">{t('署名すると、あなたがこの文を認めた証拠になります。下の文を最後まで読んでください。')}</p>
      <p>{t('アプリの ID')} <span className="mono">{appId}</span></p>
      {executable ? <p>{t('実行ファイル')} <span className="mono signature-executable">{executable}</span></p>
        : <p role="alert">{t('実行ファイルを確認できませんでした。頼んだ覚えがなければ、署名しないで閉じてください。')}</p>}
      <pre className="signature-message" role="region" aria-label={t('署名する文')} tabIndex={0}>{message}</pre>
      <p>{t('全部で {lines} 行・{characters} 文字', { lines: message.split('\n').length, characters: [...message].length })}</p>
      <div className="modal-actions">
        {onDismiss && <button type="button" className="secondary" autoFocus onClick={onDismiss}>{t('署名しないで閉じる')}</button>}
        {selection.candidates[0] && <button type="button" className="primary" disabled={!ready} onClick={() => onSelect(selection.candidates[0]!.id)}>{t('この文に署名する')}</button>}
      </div>
    </section>
  </div>
}

export function AppHandoffSelectionDialog({ selection, onSelect, onDismiss }: {
  selection: AppHandoffSelection
  onSelect: (credentialId: string, apiId?: string) => void
  onDismiss?: () => void
}) {
  if (selection.signature) return <AppSignatureDialog key={selection.selectionId} selection={selection} signature={selection.signature} onSelect={onSelect} onDismiss={onDismiss} />
  const host = selection.installHost
  return <div className="modal-backdrop">
    <section className="modal app-delivery-dialog" role="dialog" aria-modal="true" aria-label={t('アプリへ渡す項目の選択')}>
      <div className="modal-header"><div><span className="eyebrow">{t('鍵ハブ')}</span><h2>{t('{displayName}へ渡す項目を選んでください', { displayName: shownAppName(selection.displayName) })}</h2></div></div>
      <p className="dialog-lead">{t('IDとパスワードは表示しません。項目名と保存先を確認して選んでください。')}</p>
      {selection.destination && <p>{t('配置先 ')}<strong>{selection.destination}</strong></p>}
      {selection.dedicatedInstallKey && <p>{t('専用の公開鍵が未登録の場合は配置先に追加します。鍵の利用は今回の配置に限ります。')}</p>}
      {host && <div className={`safety-callout host-key-notice${host.changed ? ' danger-callout' : ''}`} role={host.changed ? 'alert' : 'status'}>
        {host.changed ? <>
          <strong>{t('SSH ホスト鍵が変わりました')}</strong>
          <p>{t('別のサーバーにつながった可能性があります。続ける前に管理者へ指紋をご確認ください。')}</p>
          <p>{t('固定し直すには Windows Hello が必要です。')}</p>
        </> : <p>{t('SSH ホスト鍵を初めて固定します。管理者から得た指紋と照合してください。')}</p>}
        <div className="host-key-comparison">
          {host.changed && <p>{host.previouslyPinned ? t('固定済みの指紋') : t('既知ホスト一覧の指紋')}
            {host.previousFingerprints.map(value => <strong key={value} className="host-key-fingerprint">{value}</strong>)}
          </p>}
          <p>{host.changed ? t('今回の指紋') : t('SSH ホスト鍵の指紋')} <strong className="host-key-fingerprint">{host.fingerprint}</strong></p>
        </div>
      </div>}
      {selection.changedExecutable && <div className="safety-callout danger-callout" role="alert">
        <strong>{t('前に許可した時と、アプリの実行ファイルが違います')}</strong>
        <p>{t('アプリを更新した覚えがなければ、渡さずに閉じてください。別のプログラムが同じ名前を名乗っている可能性があります。')}</p>
        <p>{t('前に許可した実行ファイル')} <span className="mono">{selection.changedExecutable.before}</span></p>
        <p>{t('今回の実行ファイル')} <span className="mono">{selection.changedExecutable.now}</span></p>
      </div>}
      {selection.remembersApproval && <p>{t('許可は選んだ項目とこのアプリの組み合わせに限り、受け渡し履歴から取り消せます。')}</p>}
      {selection.changedAfterDisplay && <p className="safety-callout" role="status">{t('候補の内容が変わったため、最新の項目をもう一度選んでください。')}</p>}
      {selection.apiCandidates ? <form key={selection.selectionId} onSubmit={(event) => {
        event.preventDefault()
        const form = new FormData(event.currentTarget)
        const pick = (name: string, choices: AppHandoffSelection['candidates']) => {
          const index = form.get(name)
          return typeof index === 'string' && /^\d+$/.test(index) ? choices[Number(index)]?.id : undefined
        }
        const mailbox = pick('mailbox', selection.candidates)
        const api = pick('api', selection.apiCandidates ?? [])
        if (mailbox && api) onSelect(mailbox, api)
      }}>
        <p>{t('メールボックスの新規作成に使うメール項目と XServer API キーを選んでください。')}</p>
        {selection.apiCandidates.length === 0 && <p className="empty-note">{t('XServer の鍵は、別のログイン項目に保存しておきます。URL は https://api.xserver.ne.jp、パスワードは API キー、ログインIDにはサーバー初期ドメインを入れます。初期ドメインは省略できます。')}</p>}
        {([['mailbox', t('メール項目'), selection.candidates], ['api', t('XServer API キー'), selection.apiCandidates]] as const)
          .map(([name, label, choices]) => <label key={name}>{label}
            <select name={name} required defaultValue="">
              <option value="">{choices.length ? t('項目を選んでください') : t('該当する項目がありません')}</option>
              {choices.map((candidate, index) => <option key={candidate.id} value={index}>{shownSpacePath(candidate.path)}</option>)}
            </select>
          </label>)}
        <button type="submit" className="primary" disabled={!selection.candidates.length || !selection.apiCandidates.length}>{t('両方を渡して新規作成を許可')}</button>
      </form> : selection.candidates.length === 0
        ? <p className="empty-note">{t('対象項目が見つからなくなりました。何も渡していません。要求は期限まで保留されます。')}</p>
        : <ul className="app-grant-list">{selection.candidates.map((candidate) => <li key={candidate.id}>
          <div><strong>{candidate.title}</strong><span className="path">{shownSpacePath(candidate.path)}</span></div>
          <button type="button" className={host?.changed ? 'secondary danger-quiet' : 'primary'} onClick={() => onSelect(candidate.id)}>
            {host?.changed ? t('鍵を固定し直して配置') : host ? t('Windows Hello で鍵を固定して配置') : selection.destination ? selection.remembersApproval ? t('配置して許可する') : t('この項目を配置する')
              : selection.remembersApproval ? t('渡して許可する') : t('この項目を渡す')}
          </button>
        </li>)}</ul>}
      {onDismiss && <div className="modal-actions">
        <button key={selection.selectionId} type="button" className={host?.changed ? 'primary' : 'secondary'}
          autoFocus={host?.changed} onClick={onDismiss}>{t('閉じる')}</button>
      </div>}
    </section>
  </div>
}
