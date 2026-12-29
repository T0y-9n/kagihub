import { tKey } from '../../i18n/translate'

/**
 * Item colors (KeePass's per-entry BackgroundColor). The person picks one of a fixed palette or none;
 * there is no free color input, so the list stays readable. A stored id the palette does not know
 * (written by a newer version) is kept as it is and simply not drawn.
 */
export interface EntryColor {
  id: string
  /** Japanese name, shown in the picker and accepted by the `color:` search term. */
  label: string
  /** `#RRGGBB`, written to KeePass as BackgroundColor. */
  hex: string
}

export const ENTRY_COLORS: readonly EntryColor[] = [
  { id: 'red', label: tKey('赤'), hex: '#E5484D' },
  { id: 'orange', label: tKey('橙'), hex: '#F76B15' },
  { id: 'yellow', label: tKey('黄'), hex: '#FFC53D' },
  { id: 'green', label: tKey('緑'), hex: '#30A46C' },
  { id: 'blue', label: tKey('青'), hex: '#3E63DD' },
  { id: 'purple', label: tKey('紫'), hex: '#8E4EC6' },
  { id: 'pink', label: tKey('ピンク'), hex: '#D6409F' },
  { id: 'gray', label: tKey('灰'), hex: '#8B8D98' },
]

const byId = new Map(ENTRY_COLORS.map((color) => [color.id, color]))

export function entryColorDefinition(id: string | undefined): EntryColor | undefined {
  return id ? byId.get(id) : undefined
}

export function isEntryColorId(id: unknown): id is string {
  return typeof id === 'string' && byId.has(id)
}

/** Hue in degrees and saturation 0..1 (HSL) of an `#RRGGBB` value; undefined for anything else. */
function hueAndSaturation(hex: string): { hue: number; saturation: number } | undefined {
  const match = /^#([0-9a-f]{2})([0-9a-f]{2})([0-9a-f]{2})$/iu.exec(hex.trim())
  if (!match) return undefined
  const [r, g, b] = match.slice(1).map((part) => Number.parseInt(part, 16) / 255) as [number, number, number]
  const max = Math.max(r, g, b), min = Math.min(r, g, b), delta = max - min
  const lightness = (max + min) / 2
  const saturation = delta === 0 ? 0 : delta / (1 - Math.abs(2 * lightness - 1))
  if (delta === 0) return { hue: 0, saturation }
  const hue = max === r ? 60 * (((g - b) / delta) % 6) : max === g ? 60 * ((b - r) / delta + 2) : 60 * ((r - g) / delta + 4)
  return { hue: (hue + 360) % 360, saturation }
}

const GRAY_SATURATION = 0.15

/**
 * The palette color closest to a KeePass `#RRGGBB` value. KeePass users often pick pale tints, so the
 * match goes by hue (a pale red stays red) and only nearly colorless values become gray.
 */
export function nearestEntryColor(hex: string | undefined): string | undefined {
  if (!hex) return undefined
  const exact = ENTRY_COLORS.find((color) => color.hex.toLowerCase() === hex.trim().toLowerCase())
  if (exact) return exact.id
  const target = hueAndSaturation(hex)
  if (!target) return undefined
  if (target.saturation < GRAY_SATURATION) return 'gray'
  let best: EntryColor | undefined, bestDistance = Infinity
  for (const color of ENTRY_COLORS) {
    if (color.id === 'gray') continue
    const hue = hueAndSaturation(color.hex)!.hue
    const raw = Math.abs(hue - target.hue)
    const distance = Math.min(raw, 360 - raw)
    if (distance < bestDistance) { best = color; bestDistance = distance }
  }
  return best?.id
}

/** True when a `color:` search value names this color (by Japanese name or id, after NFKC + lower-case). */
export function entryColorMatches(id: string | undefined, normalizedValue: string): boolean {
  const color = entryColorDefinition(id)
  return Boolean(color && (color.id === normalizedValue || color.label.normalize('NFKC').toLocaleLowerCase('ja') === normalizedValue))
}
