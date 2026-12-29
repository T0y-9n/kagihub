import { t, tKey } from './index.ts'

const SPACE_NAMES = [tKey('共有'), tKey('個人')]

/**
 * A path handed to another app starts with the stored space name, because that app matches it.
 * Only what a person sees follows the chosen language.
 */
export function shownSpacePath(path: string): string {
  const name = SPACE_NAMES.find((space) => path === space || path.startsWith(`${space} / `))
  return name ? t(name) + path.slice(name.length) : path
}
