import { CircleHelp, X } from 'lucide-react'
import { useEffect, useLayoutEffect, useRef, useState, type ReactNode } from 'react'
import { getLocale, t } from '../i18n'

export function SearchQueryHelp({ headingId, closeButton }: { headingId: string; closeButton?: ReactNode }) {
  // The Japanese spellings of the operators only help someone reading Japanese.
  const japanese = getLocale() === 'ja'
  return <section className="search-query-help" aria-labelledby={headingId}>
    <div className="search-help-heading"><h3 id={headingId}>{t('検索の絞り込み')}</h3>{closeButton}</div>
    <p>{t('空白で区切るとすべてを含む項目を探します。空白を含む語は ')}<code>"..."</code>{t(' で囲み、除く語は先頭に ')}<code>-</code>{t(' を付けます。')}</p>
    <dl>
      <div><dt>{t('欄')}</dt><dd><code>title:</code> <code>url:</code> <code>tag:</code> <code>note:</code> <code>user:</code> <code>kind:</code> <code>space:</code> <code>color:</code></dd></div>
      <div><dt>{t('状態')}</dt><dd><code>is:favorite</code> <code>is:archived</code></dd></div>
      <div><dt>{t('有無')}</dt><dd><code>has:totp</code> <code>has:attachment</code> <code>has:passkey</code> <code>has:ssh</code></dd></div>
    </dl>
    <table className="search-help-expiry">
      <caption>{t('期限')}</caption>
      <thead><tr><th scope="col">{t('書き方')}</th><th scope="col">{t('意味')}</th></tr></thead>
      <tbody>
        <tr><td><code>is:expired</code>{japanese && <> <code>{/* i18n-data */ 'is:期限切れ'}</code></>}</td><td>{t('期限切れ')}</td></tr>
        <tr><td><code>is:expiring</code>{japanese && <> <code>{/* i18n-data */ 'is:期限間近'}</code></>}</td><td>{t('期限まで14日以内')}</td></tr>
        <tr><td><code>expiring:30</code>{japanese && <> <code>{/* i18n-data */ '期限間近:30'}</code></>}</td><td>{t('期限まで指定の日数以内')}</td></tr>
      </tbody>
    </table>
    <p className="form-hint">{t('例: ')}<code>{t('tag:仕事 -is:archived')}</code>{t('。すぐ呼べる小窓では項目名と URL だけを検索します。')}</p>
  </section>
}

export function SearchHelpMenu() {
  const [open, setOpen] = useState(false)
  const root = useRef<HTMLDivElement>(null)
  const toggle = useRef<HTMLButtonElement>(null)
  const closeButton = useRef<HTMLButtonElement>(null)
  const title = 'search-query-help-title'

  useLayoutEffect(() => { if (open) closeButton.current?.focus() }, [open])

  useEffect(() => {
    if (!open) return
    const closeOutside = (event: PointerEvent) => {
      if (!root.current?.contains(event.target as Node)) setOpen(false)
    }
    document.addEventListener('pointerdown', closeOutside)
    return () => document.removeEventListener('pointerdown', closeOutside)
  }, [open])

  const close = () => {
    setOpen(false)
    toggle.current?.focus()
  }

  return <div ref={root} onKeyDown={event => {
    if (event.key === 'Escape' && open) {
      event.stopPropagation()
      close()
    }
  }}>
    <button ref={toggle} type="button" onClick={() => { if (open) close(); else setOpen(true) }}
      aria-label={t('検索の絞り込みを開く')} title={t('検索の絞り込み')} aria-haspopup="dialog" aria-expanded={open}><CircleHelp size={16} /></button>
    {open && <div className="search-help-popover" role="dialog" aria-labelledby={title}>
      <SearchQueryHelp headingId={title} closeButton={
        <button ref={closeButton} type="button" onClick={close} aria-label={t('閉じる')}><X size={16} /></button>
      } />
    </div>}
  </div>
}
