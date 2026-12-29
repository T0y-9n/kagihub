import { RotateCcw, Search, X } from 'lucide-react'
import { useEffect, useMemo, useState } from 'react'
import { searchIcons } from '../features/vault/iconCatalog'
import { EntryIcon } from './EntryIcon'
import { t } from '../i18n/index.ts'

interface Props {
  title: string
  url?: string
  kind: import('../features/vault/types').EntryKind
  /** The icon chosen now, if any. */
  current?: string
  /** `undefined` means "back to the icon guessed from the title and URL". */
  onChoose: (icon: string | undefined) => void
  onClose: () => void
}

/**
 * Choosing the line icon of one group or login. The set is grouped by what an entry is for and is
 * searched in Japanese (katakana and hiragana alike) or English. Choosing saves and closes at once:
 * there is nothing else to confirm, and the old icon is one click away again.
 */
export function IconPickerDialog({ title, url, kind, current, onChoose, onClose }: Props) {
  const [query, setQuery] = useState('')
  const groups = useMemo(() => searchIcons(query), [query])
  useEffect(() => {
    const close = (event: KeyboardEvent) => { if (event.key === 'Escape') onClose() }
    window.addEventListener('keydown', close)
    return () => window.removeEventListener('keydown', close)
  }, [onClose])
  return <div className="modal-backdrop" onClick={(event) => { if (event.target === event.currentTarget) onClose() }}>
    <section className="modal icon-picker-dialog" role="dialog" aria-modal="true" aria-label={t('アイコンを選ぶ')}>
      <div className="modal-header">
        <div><span className="eyebrow">{t('アイコンを選ぶ')}</span><h2>{title}</h2></div>
        <button type="button" className="icon-button" onClick={onClose} aria-label={t('閉じる')}><X /></button>
      </div>
      <div className="icon-picker-tools">
        <label className="icon-picker-search">
          <Search size={16} aria-hidden="true" />
          <input type="search" autoFocus value={query} onChange={(event) => setQuery(event.target.value)}
            placeholder={t('用途や名前で探す（例: サーバー、銀行、家）')} aria-label={t('アイコンを探す')} />
        </label>
        <button type="button" className="secondary" disabled={!current} onClick={() => onChoose(undefined)}
          title={t('名前と URL から自動で決まるアイコンに戻す')}>
          <RotateCcw size={16} /><EntryIcon title={title} url={url} kind={kind} size={16} />{t('自動に戻す')}
        </button>
      </div>
      <div className="icon-picker-groups">
        {groups.length === 0 && <p className="icon-picker-empty">{t('「{query}」に合うアイコンはありません', { query })}</p>}
        {groups.map((group) => <section key={group.name} className="icon-picker-group" aria-label={t(group.name)}>
          <h3>{t(group.name)}</h3>
          <div className="icon-picker-grid">
            {group.icons.map((choice) => <button type="button" key={choice.id} data-icon={choice.id}
              className={`icon-picker-option ${current === choice.id ? 'is-selected' : ''}`}
              aria-label={t(choice.label)} aria-pressed={current === choice.id} title={t(choice.label)}
              onClick={() => onChoose(choice.id)}>
              <choice.Icon size={22} aria-hidden="true" /><span>{t(choice.label)}</span>
            </button>)}
          </div>
        </section>)}
      </div>
    </section>
  </div>
}
