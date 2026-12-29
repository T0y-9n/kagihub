import { describe, expect, it } from 'vitest'
import { PANE_LIMITS, clampPaneWidths, parsePaneWidths, resizePane } from './paneWidths'

describe('pane widths', () => {
  it('keeps each pane inside its limits', () => {
    expect(clampPaneWidths({ tree: 20, detail: 5000 }, 1600)).toEqual({ tree: PANE_LIMITS.treeMin, detail: PANE_LIMITS.detailMax })
  })

  it('never squeezes the list below its minimum; the detail gives way first, then the tree', () => {
    const widths = clampPaneWidths({ tree: 400, detail: 600 }, 1100)
    expect(1100 - widths.tree - widths.detail).toBeGreaterThanOrEqual(PANE_LIMITS.listMin)
    expect(widths.tree).toBe(400)
    const tight = clampPaneWidths({ tree: 400, detail: 600 }, 800)
    expect(tight.detail).toBe(PANE_LIMITS.detailMin)
    expect(800 - tight.tree - tight.detail).toBeGreaterThanOrEqual(PANE_LIMITS.listMin)
  })

  it('moving the left border widens the tree; moving the right border to the left widens the detail', () => {
    const start = { tree: 268, detail: 360 }
    expect(resizePane(start, 'tree', 40, 1600)).toEqual({ tree: 308, detail: 360 })
    expect(resizePane(start, 'detail', -50, 1600)).toEqual({ tree: 268, detail: 410 })
  })

  it('reads back only a well-formed saved value', () => {
    expect(parsePaneWidths(JSON.stringify({ tree: 300, detail: 400 }))).toEqual({ tree: 300, detail: 400 })
    expect(parsePaneWidths('{"tree":"wide"}')).toBeNull()
    expect(parsePaneWidths('not json')).toBeNull()
    expect(parsePaneWidths(null)).toBeNull()
  })
})
