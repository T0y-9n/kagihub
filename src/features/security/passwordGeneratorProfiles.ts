import { generatePassphrase, type PassphraseOptions, type PassphraseSeparator } from './passphrase'
import { generatePin, generateStrongPassword, type PasswordGeneratorOptions } from './passwordSecurity'
import passwordRuleResources from '../../../extension/resources/password-rules/password-rules.json'
import { generatePasswordForRules, parsePasswordRules, passwordRulesForHostname } from '../../../extension/password-rules.js'
import { getLocale, t } from '../../i18n/translate.ts'

export type PasswordGeneratorMode = 'characters' | 'words' | 'pin'

export interface PasswordGeneratorSettings {
  mode: PasswordGeneratorMode
  characters: PasswordGeneratorOptions
  words: PassphraseOptions
  pinLength: number
}

export interface PasswordGeneratorProfile {
  id: string
  name: string
  settings: PasswordGeneratorSettings
  builtIn?: true
}

export interface PasswordGeneratorProfileState {
  profiles: PasswordGeneratorProfile[]
  defaultProfileId: string
}

export interface SitePasswordRule {
  domain: string
  rules: string
}

export function passwordRuleForUrl(value: string): SitePasswordRule | null {
  if (!value.trim()) return null
  try {
    const url = new URL(value.includes('://') ? value : `https://${value}`)
    return passwordRulesForHostname(passwordRuleResources, url.hostname)
  } catch { return null }
}

export function generateForSitePasswordRule(rule: SitePasswordRule): string {
  return generatePasswordForRules(parsePasswordRules(rule.rules))
}

interface StoredPasswordGeneratorProfiles {
  version: 1
  defaultProfileId: string
  profiles: PasswordGeneratorProfile[]
}

export const STANDARD_GENERATOR_PROFILE_ID = 'standard'
const STORAGE_KEY = 'key-vault:password-generator-profiles'
const SEPARATORS: readonly PassphraseSeparator[] = ['-', ' ', '.', '_']

export const STANDARD_GENERATOR_SETTINGS: PasswordGeneratorSettings = {
  mode: 'characters',
  characters: {
    length: 20,
    lowercase: true,
    uppercase: true,
    numbers: true,
    symbols: true,
    excludeSimilar: true,
    excludedCharacters: '',
    symbolCharacters: '!@#$%^&*()-_=+[]{}:,.?',
  },
  words: { words: 6, separator: '-', capitalize: false, number: false },
  pinLength: 6,
}

function cloneSettings(settings: PasswordGeneratorSettings): PasswordGeneratorSettings {
  return { ...settings, characters: { ...settings.characters }, words: { ...settings.words } }
}

function standardProfile(): PasswordGeneratorProfile {
  return { id: STANDARD_GENERATOR_PROFILE_ID, name: /* i18n-data */ '標準', settings: cloneSettings(STANDARD_GENERATOR_SETTINGS), builtIn: true }
}

export function createDefaultPasswordGeneratorProfileState(): PasswordGeneratorProfileState {
  return { profiles: [standardProfile()], defaultProfileId: STANDARD_GENERATOR_PROFILE_ID }
}

function isObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
}

function isIntegerBetween(value: unknown, minimum: number, maximum: number): value is number {
  return Number.isSafeInteger(value) && Number(value) >= minimum && Number(value) <= maximum
}

function isBoolean(value: unknown): value is boolean {
  return typeof value === 'boolean'
}

function assertUsableSettings(settings: PasswordGeneratorSettings): void {
  generateStrongPassword(settings.characters)
  generatePassphrase(settings.words)
  generatePin(settings.pinLength)
}

function readSettings(value: unknown): PasswordGeneratorSettings | null {
  if (!isObject(value) || !['characters', 'words', 'pin'].includes(String(value.mode))) return null
  const characters = value.characters
  const words = value.words
  if (!isObject(characters) || !isObject(words)) return null
  if (!isIntegerBetween(characters.length, 12, 64) || !isBoolean(characters.lowercase) || !isBoolean(characters.uppercase)
    || !isBoolean(characters.numbers) || !isBoolean(characters.symbols) || !isBoolean(characters.excludeSimilar)
    || typeof characters.excludedCharacters !== 'string' || typeof characters.symbolCharacters !== 'string') return null
  if (!isIntegerBetween(words.words, 4, 10) || !SEPARATORS.includes(words.separator as PassphraseSeparator)
    || !isBoolean(words.capitalize) || !isBoolean(words.number) || !isIntegerBetween(value.pinLength, 4, 12)) return null
  const settings: PasswordGeneratorSettings = {
    mode: value.mode as PasswordGeneratorMode,
    characters: {
      length: characters.length,
      lowercase: characters.lowercase,
      uppercase: characters.uppercase,
      numbers: characters.numbers,
      symbols: characters.symbols,
      excludeSimilar: characters.excludeSimilar,
      excludedCharacters: characters.excludedCharacters,
      symbolCharacters: characters.symbolCharacters,
    },
    words: { words: words.words, separator: words.separator as PassphraseSeparator, capitalize: words.capitalize, number: words.number },
    pinLength: value.pinLength,
  }
  try {
    assertUsableSettings(settings)
    return settings
  } catch {
    return null
  }
}

function normalizedName(name: string): string {
  return name.normalize('NFKC').trim().toLocaleLowerCase(getLocale())
}

function cleanName(name: string): string {
  const cleaned = name.normalize('NFKC').trim()
  if (!cleaned) throw new Error(t('型の名前を入れてください'))
  if (cleaned.length > 40) throw new Error(t('型の名前は40文字以内にしてください'))
  return cleaned
}

function assertUniqueName(state: PasswordGeneratorProfileState, name: string, exceptId?: string): void {
  const normalized = normalizedName(name)
  if (exceptId !== STANDARD_GENERATOR_PROFILE_ID && normalized === normalizedName(t('標準'))) throw new Error(t('同じ名前の型があります'))
  if (state.profiles.some(profile => profile.id !== exceptId && normalizedName(profile.name) === normalized)) {
    throw new Error(t('同じ名前の型があります'))
  }
}

export function parsePasswordGeneratorProfileState(raw: string | null): PasswordGeneratorProfileState {
  if (!raw) return createDefaultPasswordGeneratorProfileState()
  try {
    const stored: unknown = JSON.parse(raw)
    if (!isObject(stored) || stored.version !== 1 || !Array.isArray(stored.profiles) || typeof stored.defaultProfileId !== 'string') {
      return createDefaultPasswordGeneratorProfileState()
    }
    const profiles: PasswordGeneratorProfile[] = []
    const ids = new Set([STANDARD_GENERATOR_PROFILE_ID])
    const names = new Set([normalizedName(/* i18n-data */ '標準')])
    for (const value of stored.profiles) {
      // One unreadable profile is left out by itself; giving up here would lose the others at the next save.
      if (!isObject(value) || typeof value.id !== 'string' || !value.id || value.id.length > 100 || ids.has(value.id)
        || typeof value.name !== 'string') continue
      let name: string
      try { name = cleanName(value.name) } catch { continue }
      const normalized = normalizedName(name)
      const settings = readSettings(value.settings)
      if (!settings || names.has(normalized)) continue
      ids.add(value.id)
      names.add(normalized)
      profiles.push({ id: value.id, name, settings })
    }
    return { profiles: [standardProfile(), ...profiles],
      defaultProfileId: ids.has(stored.defaultProfileId) ? stored.defaultProfileId : STANDARD_GENERATOR_PROFILE_ID }
  } catch {
    return createDefaultPasswordGeneratorProfileState()
  }
}

export function serializePasswordGeneratorProfileState(state: PasswordGeneratorProfileState): string {
  const stored: StoredPasswordGeneratorProfiles = {
    version: 1,
    defaultProfileId: state.defaultProfileId,
    profiles: state.profiles.filter(profile => profile.id !== STANDARD_GENERATOR_PROFILE_ID)
      .map(profile => ({ id: profile.id, name: profile.name, settings: cloneSettings(profile.settings) })),
  }
  return JSON.stringify(stored)
}

export function readPasswordGeneratorProfileState(storage?: Pick<Storage, 'getItem'>): PasswordGeneratorProfileState {
  const target = storage ?? (typeof localStorage === 'undefined' ? null : localStorage)
  if (!target) return createDefaultPasswordGeneratorProfileState()
  try { return parsePasswordGeneratorProfileState(target.getItem(STORAGE_KEY)) }
  catch { return createDefaultPasswordGeneratorProfileState() }
}

export function savePasswordGeneratorProfileState(state: PasswordGeneratorProfileState, storage?: Pick<Storage, 'setItem'>): void {
  const target = storage ?? (typeof localStorage === 'undefined' ? null : localStorage)
  target?.setItem(STORAGE_KEY, serializePasswordGeneratorProfileState(state))
}

export function addPasswordGeneratorProfile(state: PasswordGeneratorProfileState, name: string, settings: PasswordGeneratorSettings,
  id = crypto.randomUUID()): PasswordGeneratorProfileState {
  const cleaned = cleanName(name)
  assertUniqueName(state, cleaned)
  assertUsableSettings(settings)
  return { ...state, profiles: [...state.profiles, { id, name: cleaned, settings: cloneSettings(settings) }] }
}

export function renamePasswordGeneratorProfile(state: PasswordGeneratorProfileState, id: string, name: string): PasswordGeneratorProfileState {
  if (id === STANDARD_GENERATOR_PROFILE_ID) throw new Error(t('標準は変更できません'))
  if (!state.profiles.some(profile => profile.id === id)) throw new Error(t('型が見つかりません'))
  const cleaned = cleanName(name)
  assertUniqueName(state, cleaned, id)
  return { ...state, profiles: state.profiles.map(profile => profile.id === id ? { ...profile, name: cleaned } : profile) }
}

export function deletePasswordGeneratorProfile(state: PasswordGeneratorProfileState, id: string): PasswordGeneratorProfileState {
  if (id === STANDARD_GENERATOR_PROFILE_ID) throw new Error(t('標準は削除できません'))
  if (!state.profiles.some(profile => profile.id === id)) throw new Error(t('型が見つかりません'))
  return {
    profiles: state.profiles.filter(profile => profile.id !== id),
    defaultProfileId: state.defaultProfileId === id ? STANDARD_GENERATOR_PROFILE_ID : state.defaultProfileId,
  }
}

export function setDefaultPasswordGeneratorProfile(state: PasswordGeneratorProfileState, id: string): PasswordGeneratorProfileState {
  if (!state.profiles.some(profile => profile.id === id)) throw new Error(t('型が見つかりません'))
  return { ...state, defaultProfileId: id }
}

export function generatorSettingsForProfile(state: PasswordGeneratorProfileState, id: string): PasswordGeneratorSettings {
  const profile = state.profiles.find(item => item.id === id) ?? state.profiles.find(item => item.id === STANDARD_GENERATOR_PROFILE_ID)
  return cloneSettings(profile?.settings ?? STANDARD_GENERATOR_SETTINGS)
}

/** One value for these settings, from the same crypto-backed generators the single candidate uses. */
export function generateFromSettings(settings: PasswordGeneratorSettings): string {
  return settings.mode === 'words' ? generatePassphrase(settings.words)
    : settings.mode === 'pin' ? generatePin(settings.pinLength) : generateStrongPassword(settings.characters)
}

export const PASSWORD_LIST_MIN = 2
export const PASSWORD_LIST_MAX = 100
// Draws per wanted value before giving up. The smallest space the settings allow (4-digit PINs, 10,000
// values) fills 100 distinct values in about 100.5 draws, so this cap is only reached by a broken generator.
const PASSWORD_LIST_DRAWS_PER_VALUE = 20

/**
 * Several distinct values for these settings at once (KeePass "Generate a password list"). A value
 * drawn again is dropped and drawn anew, so the list never holds the same value twice.
 */
export function generatePasswordList(settings: PasswordGeneratorSettings, count: number): string[] {
  if (!Number.isSafeInteger(count) || count < PASSWORD_LIST_MIN || count > PASSWORD_LIST_MAX) {
    throw new Error(t('作る数は{PASSWORD_LIST_MIN}〜{PASSWORD_LIST_MAX}個にしてください。', { PASSWORD_LIST_MIN, PASSWORD_LIST_MAX }))
  }
  const values = new Set<string>()
  for (let draws = 0; values.size < count; draws += 1) {
    if (draws >= count * PASSWORD_LIST_DRAWS_PER_VALUE) throw new Error(t('重ならない値を作れませんでした。設定を見直してください。'))
    values.add(generateFromSettings(settings))
  }
  return [...values]
}
