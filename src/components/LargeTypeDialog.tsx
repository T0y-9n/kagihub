import { X } from 'lucide-react'
import { useEffect, useMemo, useRef } from 'react'
import { LARGE_TYPE_CLOSE_MS, largeTypeCells } from '../features/security/largeType'
import { t } from '../i18n'

interface Props {
  label: string
  value: string
  onClose: () => void
}

/**
 * One hidden value in large type, one numbered cell per character (1Password's "Large Type"), for
 * typing it on a device the vault cannot fill. Digits and symbols take their own colour so 0/O and
 * 1/l/I are told apart. It closes on Esc, on a click outside, after 30 seconds, and with the detail
 * pane when the vault locks (the pane unmounts).
 */
export function LargeTypeDialog({ label, value, onClose }: Props) {
  const cells = useMemo(() => largeTypeCells(value), [value])
  // The parent passes a fresh closure on every render; holding it in a ref keeps the 30-second
  // timer from restarting each time the detail pane re-renders.
  const closeRef = useRef(onClose)
  closeRef.current = onClose
  useEffect(() => {
    const close = (event: KeyboardEvent) => { if (event.key === 'Escape') closeRef.current() }
    window.addEventListener('keydown', close)
    const timer = window.setTimeout(() => closeRef.current(), LARGE_TYPE_CLOSE_MS)
    return () => { window.removeEventListener('keydown', close); window.clearTimeout(timer) }
  }, [])
  return <div className="modal-backdrop" onClick={(event) => { if (event.target === event.currentTarget) onClose() }}>
    <section className="modal large-type-dialog" role="dialog" aria-modal="true" aria-label={t('{label}を大きく表示', { label })}>
      <div className="modal-header">
        <div><span className="eyebrow">{t('大きく表示')}</span><h2>{t('{label}（{count}文字）', { label, count: cells.length })}</h2></div>
        <button type="button" className="icon-button" onClick={onClose} aria-label={t('閉じる')} autoFocus><X /></button>
      </div>
      <p className="dialog-lead">{t('別の端末で打ち込むための表示です。数字は青で下線、記号は赤で点線。30秒で閉じます。')}</p>
      <ol className="large-type-cells">
        {cells.map((cell) => <li key={cell.position} className="large-type-cell" data-kind={cell.kind}>
          {cell.kind === 'space'
            ? <span className="large-type-char" aria-label={t('空白')}><span aria-hidden="true">␣</span></span>
            : <span className="large-type-char">{cell.character}</span>}
          <span className="large-type-position">{cell.position}</span>
        </li>)}
      </ol>
    </section>
  </div>
}
