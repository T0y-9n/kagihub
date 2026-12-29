import type { UseOnlyCatalogEntryV1 } from '../core/useOnlySharing'
import { t } from '../i18n/index.ts'

export function UseOnlyRecipientPane({
  entry,
  pending = false,
  onOpenSite,
}: {
  entry: UseOnlyCatalogEntryV1
  pending?: boolean
  onOpenSite: (origin: string) => void
}) {
  return <aside className="pane detail-pane" aria-label={t('利用専用の詳細')}>
    <div className="detail-hero">
      <div><span className="eyebrow">{t('利用専用')}</span><h2>{entry.display_title}</h2></div>
    </div>
    <div className="full-path">{entry.category_path}</div>
    <p>{t('資格情報は表示されません。このサイトへの自動入力にだけ利用できます')}</p>
    <p>{t('非表示（自動入力専用）')}</p>
    {pending && <p>{t('利用準備中')}</p>}
    <p>{t('拡張を初めてつないだ後や端末を追加した後に「準備がまだです」と出たら、共有した人に「受け手の端末へ送り直す」を押してもらってください。')}</p>
    <ul>{entry.allowed_origins.map((origin) => <li key={origin}>{origin}</li>)}</ul>
    <button
      type="button"
      className="primary"
      disabled={!entry.usable || pending}
      onClick={() => { const origin = entry.allowed_origins[0]; if (origin) onOpenSite(origin) }}
    >{t('サイトを開いて自動入力')}</button>
  </aside>
}
