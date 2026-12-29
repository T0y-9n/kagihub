import { invoke } from '@tauri-apps/api/core'
import { useState } from 'react'
import type { CommanderApprovalKind } from '../core/codeReiSigningBridge'
import { getFormatLocale, t } from '../i18n'

interface SigningAuditRow {
  request_id: string
  client_id: string
  path: string
  body_sha256: string
  at_unix_ms: number
  approval_kind?: CommanderApprovalKind
  windows_hello_verified?: boolean
}

export function signingApprovalLabel(kind: CommanderApprovalKind) {
  return {
    deletion: t('削除'),
    production_replacement: t('本番の入れ替え'),
    force_merge: t('合流の強行'),
    money_or_contract: t('お金や契約'),
  }[kind]
}

export function SigningAuditSettings() {
  const [rows, setRows] = useState<SigningAuditRow[] | null>(null)
  const [loading, setLoading] = useState(false)
  const [failed, setFailed] = useState(false)

  const refresh = async () => {
    setLoading(true)
    setFailed(false)
    try {
      setRows(await invoke<SigningAuditRow[]>('signing_audit_recent'))
    } catch {
      setRows(null)
      setFailed(true)
    } finally {
      setLoading(false)
    }
  }

  return <details className="activity-log-setting" onToggle={event => {
    if (event.currentTarget.open && rows === null && !loading) void refresh()
  }}>
    <summary>{t('アプリの署名記録')}</summary>
    <button type="button" className="secondary" disabled={loading} onClick={() => void refresh()}>{t('署名記録を更新')}</button>
    {loading && <p role="status">{t('署名記録を読み込んでいます…')}</p>}
    {failed && <p role="alert">{t('署名記録を読み込めませんでした')}</p>}
    {rows?.length === 0 && <p>{t('署名の記録はまだありません')}</p>}
    {!!rows?.length && <ol className="activity-log-list" aria-label={t('アプリの署名記録')}>
      {rows.map(row => <li className="activity-log-row" key={row.request_id}>
        <time dateTime={new Date(row.at_unix_ms).toISOString()}>{new Date(row.at_unix_ms).toLocaleString(getFormatLocale())}</time>
        <div className="activity-log-row-text">
          <strong>{row.path}</strong>
          <small>{t('依頼元 {clientId}', { clientId: row.client_id })}</small>
          <small>{t('内容のハッシュ {hash}', { hash: row.body_sha256 })}</small>
          {row.approval_kind && <small>{t('承認の種別 {kind}', { kind: signingApprovalLabel(row.approval_kind) })}</small>}
          {row.windows_hello_verified !== undefined && <small>{row.windows_hello_verified
            ? t('Windows Hello で確認済み')
            : t('Windows Hello の確認なし')}</small>}
        </div>
      </li>)}
    </ol>}
  </details>
}
