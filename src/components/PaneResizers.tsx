import { useEffect, useState, type KeyboardEvent, type PointerEvent, type RefObject } from 'react'
import { resizePane, type PaneBorder, type PaneWidths } from '../features/layout/paneWidths'
import { t } from '../i18n'

interface Props {
  workspace: RefObject<HTMLElement | null>
  widths: PaneWidths | null
  onChange: (next: PaneWidths) => void
}

const KEY_STEP = 16

// Reads the columns as they are drawn, so the borders sit right on them before the person has
// ever dragged (the default widths come from the stylesheet and differ by window size).
function measure(workspace: HTMLElement): { widths: PaneWidths; total: number } | null {
  const tree = workspace.querySelector<HTMLElement>(':scope > .tree-pane')
  const detail = workspace.querySelector<HTMLElement>(':scope > .detail-pane')
  if (!tree || !detail || tree.offsetParent === null || detail.offsetParent === null) return null
  return {
    widths: { tree: tree.getBoundingClientRect().width, detail: detail.getBoundingClientRect().width },
    total: workspace.getBoundingClientRect().width,
  }
}

/** The two draggable borders of the main window: tree | list and list | detail. */
export function PaneResizers({ workspace, widths, onChange }: Props) {
  const [layout, setLayout] = useState<{ widths: PaneWidths; total: number } | null>(null)

  useEffect(() => {
    const element = workspace.current
    if (!element) return
    const update = () => setLayout(measure(element))
    update()
    const observer = new ResizeObserver(update)
    observer.observe(element)
    for (const pane of element.querySelectorAll(':scope > .pane')) observer.observe(pane)
    // A window resize also changes the stylesheet's column widths; measuring on it as well keeps the
    // borders on the columns even when the observer's callback is late (seen at 1180 -> 900 px).
    window.addEventListener('resize', update)
    return () => { observer.disconnect(); window.removeEventListener('resize', update) }
  }, [workspace, widths])

  // Three columns are not side by side (narrow window): there is no border to move.
  if (!layout) return null
  // The drawn widths, not the saved ones: the stylesheet lets a column shrink below the dragged width
  // when the window is too narrow, and the border has to stay on the line the person sees.
  const current = layout.widths

  function startDrag(border: PaneBorder, event: PointerEvent<HTMLDivElement>) {
    if (event.button !== 0 || !layout) return
    event.preventDefault()
    const handle = event.currentTarget
    handle.setPointerCapture(event.pointerId)
    const originX = event.clientX
    const start = current
    const total = layout.total
    document.body.classList.add('pane-resizing')
    const move = (moveEvent: globalThis.PointerEvent) => onChange(resizePane(start, border, moveEvent.clientX - originX, total))
    const end = () => {
      document.body.classList.remove('pane-resizing')
      handle.removeEventListener('pointermove', move)
      handle.removeEventListener('pointerup', end)
      handle.removeEventListener('pointercancel', end)
    }
    handle.addEventListener('pointermove', move)
    handle.addEventListener('pointerup', end)
    handle.addEventListener('pointercancel', end)
  }

  function nudge(border: PaneBorder, event: KeyboardEvent<HTMLDivElement>) {
    if (!layout) return
    const step = event.key === 'ArrowLeft' ? -KEY_STEP : event.key === 'ArrowRight' ? KEY_STEP : 0
    if (!step) return
    event.preventDefault()
    onChange(resizePane(current, border, step, layout.total))
  }

  return <>
    <div className="pane-resizer" role="separator" aria-orientation="vertical" tabIndex={0}
      aria-label={t('分類と一覧の境目')} aria-valuenow={Math.round(current.tree)}
      style={{ left: `${current.tree}px` }}
      onPointerDown={event => startDrag('tree', event)} onKeyDown={event => nudge('tree', event)} />
    <div className="pane-resizer" role="separator" aria-orientation="vertical" tabIndex={0}
      aria-label={t('一覧と詳細の境目')} aria-valuenow={Math.round(current.detail)}
      style={{ left: `${layout.total - current.detail}px` }}
      onPointerDown={event => startDrag('detail', event)} onKeyDown={event => nudge('detail', event)} />
  </>
}
