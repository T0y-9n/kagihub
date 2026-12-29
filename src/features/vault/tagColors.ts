/**
 * Tag colors (KeePassXC / Bitwarden style): a tag can carry one of the item colors, drawn as a
 * small mark on the tag chip and in the sidebar's tag tree.
 *
 * The colors live in the encrypted settings of the personal document, for both spaces. A color
 * is a way of reading the list, not a fact about the items, so a shared-space tag's color is the
 * reader's own: a member who may not change the shared items can still color its tags, and
 * nothing is written to the shared document (no permission check, no conflict with other members).
 *
 * Keys are tag path keys (entryTags.ts `tagPathKey`), so case, full-width forms and spaces around
 * "/" do not split one tag into several colors. A color id this version does not know (written by
 * a newer one) is kept and simply not drawn, as for item colors.
 */
import type { VaultSettings } from '../../core'
import { entryColorDefinition, isEntryColorId, type EntryColor } from './entryColor'
import { tagPathKey } from './entryTags'
import type { SpaceKind } from './types'
import { t } from '../../i18n/translate.ts'

export type TagColorMap = Readonly<Record<string, string>>
export type TagColors = Readonly<Record<SpaceKind, TagColorMap>>

export const TAG_COLORS_SETTING = 'tagColors'
/** Colored tags kept per space; more than any real tag list, small enough to bound the settings. */
export const TAG_COLOR_LIMIT = 500
export const EMPTY_TAG_COLORS: TagColors = { personal: {}, shared: {} }

const SPACES: readonly SpaceKind[] = ['personal', 'shared']

function colorMap(value: unknown): TagColorMap {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) return {}
  const pairs: [string, string][] = []
  const seen = new Set<string>()
  for (const [tag, color] of Object.entries(value as Record<string, unknown>)) {
    const key = tagPathKey(tag)
    if (!key || seen.has(key) || typeof color !== 'string' || !color || color.length > 40) continue
    seen.add(key)
    pairs.push([key, color])
    if (pairs.length === TAG_COLOR_LIMIT) break
  }
  // fromEntries defines own properties, so a tag named "__proto__" stays a plain key.
  return Object.fromEntries(pairs)
}

export function tagColorsFromSettings(settings: VaultSettings | undefined): TagColors {
  const raw = settings?.[TAG_COLORS_SETTING]
  const stored = typeof raw === 'object' && raw !== null && !Array.isArray(raw) ? raw as Record<string, unknown> : {}
  return { personal: colorMap(stored.personal), shared: colorMap(stored.shared) }
}

/** The settings patch that replaces every tag color (passed to saveLocalVault as personal settings). */
export function tagColorsSettings(colors: TagColors): VaultSettings {
  return { [TAG_COLORS_SETTING]: Object.fromEntries(SPACES.map((space) => [space, { ...colors[space] }])) }
}

export function tagColorOf(colors: TagColors, space: SpaceKind, tag: string): EntryColor | undefined {
  const key = tagPathKey(tag)
  return key && Object.hasOwn(colors[space], key) ? entryColorDefinition(colors[space][key]) : undefined
}

/** Gives `tag` one of the item colors, or no color with null. */
export function setTagColor(colors: TagColors, space: SpaceKind, tag: string, color: string | null): TagColors {
  const key = tagPathKey(tag)
  if (!key) throw new Error(t('色を付けるタグがありません。'))
  if (color !== null && !isEntryColorId(color)) throw new Error(t('この色は選べません。'))
  const rest = Object.entries(colors[space]).filter(([known]) => known !== key)
  if (color !== null && rest.length >= TAG_COLOR_LIMIT) throw new Error(t('色を付けられるタグは {TAG_COLOR_LIMIT} 個までです。', { TAG_COLOR_LIMIT }))
  return { ...colors, [space]: Object.fromEntries(color === null ? rest : [...rest, [key, color]]) }
}

/**
 * Moves the colors of a renamed tag and of the tags below it. When the new name already has a
 * color (a merge), that color stays.
 */
export function renameTagColors(colors: TagColors, space: SpaceKind, source: string, label: string): TagColors {
  const sourceKey = tagPathKey(source)
  if (!sourceKey) return colors
  const depth = sourceKey.split('/').length
  const kept: [string, string][] = []
  const moved: [string, string][] = []
  for (const [key, color] of Object.entries(colors[space])) {
    if (key === sourceKey || key.startsWith(`${sourceKey}/`)) moved.push([tagPathKey([label, ...key.split('/').slice(depth)].join('/')), color])
    else kept.push([key, color])
  }
  if (moved.length === 0) return colors
  const next = new Map(kept)
  for (const [key, color] of moved) if (key && !next.has(key)) next.set(key, color)
  return { ...colors, [space]: Object.fromEntries(next) }
}

/** Drops the color of a removed tag; the tags below it keep theirs (they are not removed). */
export function removeTagColor(colors: TagColors, space: SpaceKind, tag: string): TagColors {
  const key = tagPathKey(tag)
  if (!key || !Object.hasOwn(colors[space], key)) return colors
  return { ...colors, [space]: Object.fromEntries(Object.entries(colors[space]).filter(([known]) => known !== key)) }
}
