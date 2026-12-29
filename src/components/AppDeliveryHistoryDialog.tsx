import { ShieldCheck, X } from 'lucide-react'
import { grantIsLive, type AppAccessState, type AppGrant } from '../features/appGrants/appGrants'
import { displayPath, type VaultEntry } from '../features/vault/types'
import type { PairedApp } from '../integrations/browserExtension'
import { shownAppName } from '../integrations/shownAppName'
import { getFormatLocale, t } from '../i18n/index.ts'
import { shownSpacePath } from '../i18n/spacePath.ts'

/**
 * History of handoffs to apps.
 * Since no popup appears, this is **the only way a person can notice afterwards**, so the history and grant
 * revocation are on the same screen.
 * Only item paths and app names are shown; secrets are never in the records.
 */
function when(value: string): string {
  const parsed = new Date(value)
  return Number.isNaN(parsed.getTime()) ? t('不明') : parsed.toLocaleString(getFormatLocale(), { year: 'numeric', month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit' })
}

/** The pairing ledger is held by the broker, so times arrive as epoch milliseconds, not ISO strings. */
function whenMs(value: number): string {
  const parsed = new Date(value)
  return Number.isNaN(parsed.getTime()) ? t('不明') : parsed.toLocaleString(getFormatLocale(), { year: 'numeric', month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit' })
}

function entryLabel(entries: VaultEntry[], entryId: string, fallback: string, space?: VaultEntry['space']): string {
  const entry = entries.find((item) => item.id === entryId && (!space || item.space === space))
  if (!entry) return shownSpacePath(fallback) || t('(削除された項目)')
  return `${entry.space === 'shared' ? t('共有') : t('個人')} / ${displayPath(entries.filter((item) => item.space === entry.space), entry.id)}`
}

function grantState(grant: AppGrant): string {
  if (grant.revokedAt) return t('取り消し済み ({value})', { value: when(grant.revokedAt) })
  if (!grant.entrySpace) return t('承認し直しが必要')
  if (!grantIsLive(grant)) return t('90日使われなかったため失効')
  return grant.lastUsedAt ? t('有効 · 最終利用 {value}', { value: when(grant.lastUsedAt) }) : t('有効 · 未使用')
}

export function AppDeliveryHistoryDialog({ state, entries, pairedApps = [], onRevoke, onRevokeApp, onClose }: {
  state: AppAccessState
  entries: VaultEntry[]
  /** Local app paired with the broker (from the broker's ledger, not vault data). */
  pairedApps?: PairedApp[]
  onRevoke: (grantId: string) => void
  onRevokeApp?: (appId: string) => void
  onClose: () => void
}) {
  const grants = [...state.grants].sort((left, right) => right.createdAt.localeCompare(left.createdAt))
  const apps = [...pairedApps].sort((left, right) => right.pairedAt - left.pairedAt)
  return <div className="modal-backdrop"><section className="modal app-delivery-dialog" role="dialog" aria-modal="true" aria-label={t('アプリへの受け渡し履歴')}>
    <div className="modal-header"><div><span className="eyebrow">{t('ローカルアプリ')}</span><h2>{t('アプリへの受け渡し履歴')}</h2></div><button type="button" className="icon-button" data-escape-closes onClick={onClose} aria-label={t('閉じる')}><X /></button></div>
    <div className="safety-callout"><ShieldCheck /><p><strong>{t('解錠中だけ、許可したアプリへ確認なしで渡します')}</strong>{t('許可はこの金庫の中に暗号化して保存され、施錠中は許可があるかどうかも判定できません。記録にパスワードは含まれません。')}</p></div>

    <h3>{t('金庫に接続しているアプリ')}</h3>
    {apps.length === 0
      ? <p className="empty-note">{t('接続しているローカルアプリはまだありません。アプリ側から接続を要求すると、拡張のポップアップに「このアプリを金庫に接続しますか」が出ます (承認は初回の1回だけです)。')}</p>
      : <ul className="app-grant-list">{apps.map((app) => <li key={app.appId}>
        <div>
          <strong>{shownAppName(app.displayName)}</strong>
          <span className="path">{app.appId}</span>
          <span className="hint">{app.revokedAt ? t('取り消し済み ({value})', { value: whenMs(app.revokedAt) }) : t('接続中 · 承認 {value}', { value: whenMs(app.pairedAt) })}</span>
          <span className="hint mono">{t('実行ファイル: {binaryPath} · {shortHash}', { binaryPath: app.binaryPath, shortHash: app.shortHash })}</span>
          {!app.persisted && <span className="hint">{t('この接続は保存されていません。接続を仲介するアプリを再起動すると、もう一度承認が必要になります。')}</span>}
        </div>
        {!app.revokedAt && onRevokeApp && <button type="button" className="danger" onClick={() => onRevokeApp(app.appId)}>{t('接続を取り消す')}</button>}
      </li>)}</ul>}

    <h3>{t('常設の許可')}</h3>
    {grants.length === 0
      ? <p className="empty-note">{t('常設の許可はまだありません。')}</p>
      : <ul className="app-grant-list">{grants.map((grant) => <li key={grant.id}>
        <div>
          <strong>{shownAppName(grant.appLabel)}</strong>
          <span className="path">{entryLabel(entries, grant.entryId, grant.entryId, grant.entrySpace)}</span>
          <span className="hint">{grantState(grant)}{grant.purpose ? t(' · 用途 {purpose}', { purpose: grant.purpose }) : t(' · 用途の記録がない古い許可 (使われません)')}</span>
          {grant.installation && <span className="path">{grant.installation.destination}</span>}
          {grant.binarySha256 && <span className="hint mono">{t('実行ファイル: {binaryPath} · {value}', { binaryPath: grant.binaryPath ?? '', value: grant.binarySha256.slice(0, 8) })}</span>}
        </div>
        {!grant.revokedAt && <button type="button" className="danger" onClick={() => onRevoke(grant.id)}>{t('取り消す')}</button>}
      </li>)}</ul>}

    <h3>{t('受け渡しの記録')}</h3>
    {state.logs.length === 0
      ? <p className="empty-note">{t('まだ受け渡しはありません。')}</p>
      : <ul className="app-delivery-list">{state.logs.slice(0, 100).map((log) => <li key={log.id}>
        <span className="when">{when(log.at)}</span>
        <span className="app">{shownAppName(log.appLabel)}</span>
        <span className="path">{entryLabel(entries, log.entryId, log.entryPath, log.entrySpace)}</span>
        <span className={`result ${log.result.toLowerCase()}`}>{log.result === 'DELIVERED' ? t('渡した') : log.result === 'DENIED' ? t('拒否した') : t('失敗')}</span>
        <span className="mode">{log.auto ? t('確認なし (常設許可)') : t('確認して承認')}</span>
      </li>)}</ul>}

    <div className="modal-actions"><button type="button" className="primary" onClick={onClose}>{t('閉じる')}</button></div>
  </section></div>
}
