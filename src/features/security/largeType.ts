// Large type: a secret shown one character per numbered cell, so it can be read off the screen and typed
// on another device (1Password's "Large Type"). The kind decides the colour so 0/O and 1/l/I differ.

export type LargeTypeKind = 'upper' | 'lower' | 'digit' | 'symbol' | 'space' | 'other'

export interface LargeTypeCell {
  /** 1-based, as a person counts. */
  position: number
  character: string
  kind: LargeTypeKind
}

function kindOf(character: string): LargeTypeKind {
  if (/^[A-Z]$/.test(character)) return 'upper'
  if (/^[a-z]$/.test(character)) return 'lower'
  if (/^[0-9]$/.test(character)) return 'digit'
  if (/^\s$/.test(character)) return 'space'
  // Printable ASCII that is neither letter nor digit: what a password generator calls a symbol.
  if (/^[\x21-\x7e]$/.test(character)) return 'symbol'
  return 'other'
}

export function largeTypeCells(value: string): LargeTypeCell[] {
  // Array.from walks code points, so a character outside the basic plane stays one cell.
  return Array.from(value, (character, index) => ({ position: index + 1, character, kind: kindOf(character) }))
}

/** The dialog closes by itself after this long, like the 15-second reveal in the detail pane. */
export const LARGE_TYPE_CLOSE_MS = 30_000
