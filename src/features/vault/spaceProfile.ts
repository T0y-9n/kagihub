import type { VaultSettings } from '../../core'
import type { SpaceKind } from './types'
import { t } from '../../i18n/translate.ts'

/**
 * Per-space profile, the Key Vault side of KeePass "Database Settings":
 * a default user name for new logins and a short description of the space.
 * Stored as two plain keys in the encrypted space document's settings, so the
 * existing settings rules apply unchanged (an item save keeps them, sync keeps the local side).
 */
export const SPACE_DEFAULT_USER_NAME_SETTING = 'defaultUserName'
export const SPACE_DESCRIPTION_SETTING = 'spaceDescription'
export const SPACE_DESCRIPTION_MAX_CHARS = 200
export const SPACE_DEFAULT_USER_NAME_MAX_CHARS = 200

export interface SpaceProfile {
  defaultUserName: string
  description: string
}

export const EMPTY_SPACE_PROFILE: SpaceProfile = Object.freeze({ defaultUserName: '', description: '' })

/** Length in characters (code points), so a Japanese description gets the same 200 as an English one. */
function charCount(value: string): number {
  return [...value].length
}

function cut(value: string, max: number): string {
  return [...value].slice(0, max).join('')
}

function cleanUserName(value: unknown): string {
  return typeof value === 'string' ? value.trim() : ''
}

function cleanDescription(value: unknown): string {
  return typeof value === 'string' ? value.trim() : ''
}

/** Read a profile from a space's settings; anything missing or of the wrong type reads as empty. */
export function readSpaceProfile(settings: VaultSettings | undefined): SpaceProfile {
  return {
    defaultUserName: cut(cleanUserName(settings?.[SPACE_DEFAULT_USER_NAME_SETTING]), SPACE_DEFAULT_USER_NAME_MAX_CHARS),
    description: cut(cleanDescription(settings?.[SPACE_DESCRIPTION_SETTING]), SPACE_DESCRIPTION_MAX_CHARS),
  }
}

/** Settings keys to save for a profile the person typed. Too long or a line break in the user name is refused. */
export function spaceProfileSettings(profile: SpaceProfile): VaultSettings {
  const defaultUserName = cleanUserName(profile.defaultUserName)
  const description = cleanDescription(profile.description)
  if (/[\r\n]/u.test(defaultUserName)) throw new Error(t('既定のユーザー名に改行は入れられません。'))
  if (charCount(defaultUserName) > SPACE_DEFAULT_USER_NAME_MAX_CHARS) throw new Error(t('既定のユーザー名は{SPACE_DEFAULT_USER_NAME_MAX_CHARS}字までです。', { SPACE_DEFAULT_USER_NAME_MAX_CHARS }))
  if (charCount(description) > SPACE_DESCRIPTION_MAX_CHARS) throw new Error(t('説明は{SPACE_DESCRIPTION_MAX_CHARS}字までです。', { SPACE_DESCRIPTION_MAX_CHARS }))
  return { [SPACE_DEFAULT_USER_NAME_SETTING]: defaultUserName, [SPACE_DESCRIPTION_SETTING]: description }
}

/**
 * Profile after importing a KeePass database into a space: **a field is taken from the file only
 * when the space's field is empty.** An import never overwrites what someone already set here.
 * Values from the file are cleaned and cut to the limits instead of refusing the whole import.
 */
export function spaceProfileFromImport(current: SpaceProfile, imported: Partial<SpaceProfile>): SpaceProfile {
  const fileUserName = cut(cleanUserName(imported.defaultUserName).split(/[\r\n]/u)[0]!.trim(), SPACE_DEFAULT_USER_NAME_MAX_CHARS)
  const fileDescription = cut(cleanDescription(imported.description), SPACE_DESCRIPTION_MAX_CHARS)
  return {
    defaultUserName: current.defaultUserName || fileUserName,
    description: current.description || fileDescription,
  }
}

/**
 * A KDBX file has one Meta. Exporting one space writes that space's values; exporting several
 * writes a field only when every exported space has the same value (otherwise it stays empty
 * rather than letting one space's text stand for the others).
 */
export function kdbxMetaForSpaces(profiles: Partial<Record<SpaceKind, SpaceProfile>>, spaces: readonly SpaceKind[]): SpaceProfile {
  const selected = [...new Set(spaces)].map((space) => profiles[space] ?? EMPTY_SPACE_PROFILE)
  if (selected.length === 0) return { ...EMPTY_SPACE_PROFILE }
  const agreed = (key: keyof SpaceProfile) => selected.every((profile) => profile[key] === selected[0]![key]) ? selected[0]![key] : ''
  return { defaultUserName: agreed('defaultUserName'), description: agreed('description') }
}
