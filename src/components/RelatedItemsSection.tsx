import { Archive, ExternalLink, Link2, Trash2 } from 'lucide-react'
import { relatedItemsFor, type RelatedItemTarget } from '../features/vault/relatedItems'
import type { VaultEntry } from '../features/vault/types'
import { t } from '../i18n'

function RelatedRow({ target, positionName, onOpen, onRemove }: {
  target: RelatedItemTarget
  positionName: string
  onOpen?: (id: string) => void
  onRemove?: (id: string) => void
}) {
  const canOpen = target.state !== 'deleted' && onOpen
  return <li className={target.state === 'deleted' ? 'is-deleted' : ''}>
    {canOpen ? <button type="button" className="text-button related-item-open" aria-label={t('{title}を開く（{positionName}）', { title: target.title, positionName })} onClick={() => onOpen(target.id)}>
      <span><strong>{target.title}</strong>{target.url && <small>{target.url}</small>}</span>
      {target.state === 'archived' ? <span className="related-state"><Archive size={14} aria-hidden="true" />{t('アーカイブ')}</span> : <ExternalLink size={15} aria-hidden="true" />}
    </button> : <span><strong>{target.title}</strong></span>}
    {onRemove && <button type="button" className="icon-button" aria-label={t('{title}を関連から外す（{positionName}）', { title: target.title, positionName })} onClick={() => onRemove(target.id)}><Trash2 size={16} aria-hidden="true" /></button>}
  </li>
}

export function RelatedItemsSection({ entry, allEntries, onOpen, onRemove }: {
  entry: VaultEntry
  allEntries: VaultEntry[]
  onOpen?: (id: string) => void
  onRemove?: (id: string) => void
}) {
  const related = relatedItemsFor(allEntries, entry)
  if (!related.outgoing.length && !related.incoming.length) return null
  return <div className="detail-section related-items-section"><h3><Link2 size={15} aria-hidden="true" />{t('関連する項目')}</h3>
    {related.outgoing.length > 0 && <ul className="related-items-list" aria-label={t('関連する項目')}>
      {related.outgoing.map((target, index) => <RelatedRow key={target.id} target={target} positionName={t('関連する項目{position}件目', { position: index + 1 })} onOpen={onOpen} onRemove={onRemove} />)}
    </ul>}
    {related.incoming.length > 0 && <><h4>{t('この項目から参照されています')}</h4><ul className="related-items-list" aria-label={t('この項目を参照している項目')}>
      {related.incoming.map((target, index) => <RelatedRow key={target.id} target={target} positionName={t('参照元{position}件目', { position: index + 1 })} onOpen={onOpen} />)}
    </ul></>}
  </div>
}
