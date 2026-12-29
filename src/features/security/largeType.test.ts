import { describe, expect, it } from 'vitest'
import { largeTypeCells } from './largeType'

// Showing a secret in large type (1Password's "Large Type", KeePassXC's big view).
// Each character gets its own numbered cell so it can be typed on another device, and the kind of character
// decides its colour so 0/O and 1/l can be told apart.
describe('large type cells', () => {
  it('numbers every character from 1 and tells letters, digits, symbols and spaces apart', () => {
    expect(largeTypeCells('aB3 -')).toEqual([
      { position: 1, character: 'a', kind: 'lower' },
      { position: 2, character: 'B', kind: 'upper' },
      { position: 3, character: '3', kind: 'digit' },
      { position: 4, character: ' ', kind: 'space' },
      { position: 5, character: '-', kind: 'symbol' },
    ])
  })

  it('keeps a character outside the basic plane as one cell', () => {
    const cells = largeTypeCells('鍵😀x')
    expect(cells.map((cell) => cell.character)).toEqual(['鍵', '😀', 'x'])
    expect(cells.map((cell) => cell.kind)).toEqual(['other', 'other', 'lower'])
  })

  it('returns no cells for an empty value', () => {
    expect(largeTypeCells('')).toEqual([])
  })
})
