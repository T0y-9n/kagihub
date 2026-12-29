import { ArrowLeftRight, Eraser, ShieldCheck, X } from 'lucide-react'
import { useState } from 'react'
import { confirmAction } from '../core/confirmAction'
import type { SpaceKind, VaultEntry } from '../features/vault/types'
import { moveAllEntries } from '../features/vault/spaceMigration'
import { t, tKey } from '../i18n/index.ts'

/**
 * Temporary migration path. It exists only to move items that were imported into shared by mistake back to
 * personal in bulk. It is not a permanent feature; once migration is done, this component and the
 * 'space-migration' branch in `App.tsx` can be deleted.
 *
 * A whole space is moved, so the `parentId` hierarchy is preserved.
 * Partial moves are not offered (they would split the tree and leave items without parents).
 */
interface Props {
  entries: VaultEntry[]
  onMove: (entries: VaultEntry[], summary: string) => void
  /** Discard only the deletion records and change history of the given space (for migration). */
  onPurgeHistory: (space: SpaceKind) => void
  onClose: () => void
}

const LABEL: Record<SpaceKind, string> = { shared: tKey('共有'), personal: tKey('個人') }

export function SpaceMigrationDialog({ entries, onMove, onPurgeHistory, onClose }: Props) {
  const [confirmed, setConfirmed] = useState(false)
  const count = (space: SpaceKind) => entries.filter((entry) => entry.space === space).length

  const move = async (from: SpaceKind, to: SpaceKind) => {
    const moved = entries.filter((entry) => entry.space === from).length
    if (moved === 0) return
    if (to === 'shared' && !await confirmAction(t('個人の全項目（{moved}件）を共有へ移すと、ほかのメンバーにも見えるようになります。移しますか？', { moved }))) return
    onMove(moveAllEntries(entries, from, to), t('{value}の {moved}件を{value2}へ移しました', { value: t(LABEL[from]), moved, value2: t(LABEL[to]) }))
  }

  const purge = async (space: SpaceKind) => {
    if (await confirmAction(t('{value}の削除記録と変更履歴を消すと、元に戻せません。消しますか？', { value: t(LABEL[space]) }))) onPurgeHistory(space)
  }

  return <div className="modal-backdrop"><section className="modal" role="dialog" aria-modal="true" aria-label={t('スペースを一括で移す')}>
    <div className="modal-header"><div><span className="eyebrow">{t('移行用・一時')}</span><h2>{t('スペースを一括で移す')}</h2></div><button type="button" className="icon-button" data-escape-closes onClick={onClose} aria-label={t('閉じる')}><X /></button></div>
    <div className="safety-callout"><ShieldCheck size={20} /><p><strong>{t('共有スペースは、後から追加したスタッフにも見えます。')}</strong>{t('先に、すべての端末を同期してください。')}{t('個人の資格情報が共有に入っている場合は、スタッフを招待する前に個人へ移してください。移動は端末内で行い、次の同期で暗号文として反映されます。')}</p></div>
    <div className="import-toolbar"><span><strong>{t('共有')}</strong>{t(' {value}件 / ', { value: count('shared') })}<strong>{t('個人')}</strong>{t(' {value}件', { value: count('personal') })}</span></div>
    <label className="checkbox"><input type="checkbox" checked={confirmed} onChange={(event) => setConfirmed(event.target.checked)} />{t('移す内容を確認した')}</label>
    <div className="modal-actions">
      <button type="button" className="primary" disabled={!confirmed || count('shared') === 0} onClick={() => void move('shared', 'personal')}><ArrowLeftRight size={17} />{t('共有の全項目を個人へ')}</button>
      <button type="button" className="secondary" disabled={!confirmed || count('personal') === 0} onClick={() => void move('personal', 'shared')}><ArrowLeftRight size={17} />{t('個人の全項目を共有へ')}</button>
    </div>
    <details className="export-help"><summary>{t('削除記録と変更履歴を消す')}</summary>
      <p>{t('移した後のスペースには、他端末が削除へ追随するための記録だけが残ります (項目名・ID・パスワードは含みません)。端末が 1 台のうち、または全端末が同期済みのときは消して構いません。まだ同期していない端末があると、その端末で消したはずの項目が戻ることがあります。')}</p>
      <div className="modal-actions">
        <button type="button" className="secondary" disabled={!confirmed} onClick={() => void purge('shared')}><Eraser size={17} />{t('共有の履歴を消す')}</button>
        <button type="button" className="secondary" disabled={!confirmed} onClick={() => void purge('personal')}><Eraser size={17} />{t('個人の履歴を消す')}</button>
      </div>
    </details>
  </section></div>
}
