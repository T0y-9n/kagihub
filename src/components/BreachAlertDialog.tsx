import { ShieldAlert } from 'lucide-react'
import type { SpaceKind } from '../features/vault/types'
import { breachLine, type SiteBreachRow } from '../features/security/siteBreaches'
import { t } from '../i18n/index.ts'

interface Props {
  rows: readonly SiteBreachRow[]
  onOpenEntry: (space: SpaceKind, id: string) => void
  onClose: () => void
}

/**
 * Raised as soon as a login's site turns up in the public breach list. Each row leads
 * to the login, where the site's change page and a new password are one press away. "Later" closes it; the
 * next unlock raises it again until the password is changed. It can be turned off on the security screen.
 */
export function BreachAlertDialog({ rows, onOpenEntry, onClose }: Props) {
  return <div className="modal-backdrop">
    <section className="modal breach-alert-dialog" role="alertdialog" aria-modal="true" aria-labelledby="breach-alert-title" aria-describedby="breach-alert-lead">
      <div className="modal-header">
        <div><span className="eyebrow"><ShieldAlert size={14} aria-hidden="true" />{t(' 流出の知らせ')}</span><h2 id="breach-alert-title">{t('流出が見つかりました（{count}件）', { count: rows.length })}</h2></div>
      </div>
      <p className="dialog-lead" id="breach-alert-lead">
        {t('下のサイトで、パスワードを最後に変えた日より後に流出が報じられました。')}<strong>{t('ID とパスワードを今すぐ変えてください。')}</strong>
        {t('同じパスワードを他のサイトで使っていれば、そちらも変えてください。')}
      </p>
      <ul className="breach-alert-rows">
        {rows.map(row => <li key={`${row.space}/${row.id}`}>
          <div>
            <strong>{row.path}</strong>
            {row.breaches.map(breach => <small key={breach.name}>{breachLine(breach)}</small>)}
          </div>
          <button type="button" className="danger" onClick={() => onOpenEntry(row.space, row.id)}>{t('変更へ進む')}</button>
        </li>)}
      </ul>
      <div className="modal-actions">
        <small>{t('この知らせは、セキュリティの画面で止められます。')}</small>
        <button type="button" className="secondary" data-escape-closes onClick={onClose}>{t('あとで（次に解錠した時にまた知らせます）')}</button>
      </div>
    </section>
  </div>
}
