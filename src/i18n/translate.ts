// A small, dependency-free translation layer.
//
// The Japanese UI text itself is the key: t() returns that text while the language is Japanese, and the
// dictionary entry (en.ts) while it is English. Text that the dictionary lacks is shown in Japanese, so a
// missing translation never breaks the screen.
// Placeholders are written {name} and filled from the second argument: t(key, { count }).
// English also writes {count|item|items}: the number, then the word for one or for any other number.
// This file has no React: storage, sync and crypto code (also run in Node and in workers) translates
// its error texts from here. Components import './index', which adds the useLocale() hook.
// Adding a language means adding one dictionary to DICTIONARIES and one entry to LANGUAGES.
import { en } from './en.ts'

export type Locale = 'ja' | 'en'

/** The choices offered in the settings window, each named in its own language. */
export const LANGUAGES: ReadonlyArray<{ value: Locale; label: string }> = [
  { value: 'ja', label: '日本語' },
  { value: 'en', label: 'English' },
]

/** Japanese needs no dictionary: the keys are the Japanese text. */
const DICTIONARIES: Record<Exclude<Locale, 'ja'>, Readonly<Record<string, string>>> = { en }

const LANGUAGE_STORAGE_NAME = 'key-vault:language'

// Japanese until initLocale() runs, so tests that render components see the Japanese text.
let current: Locale = 'ja'
const listeners = new Set<() => void>()

export type TranslationValues = Readonly<Record<string, string | number>>

/** Translate one piece of UI text, filling {name} placeholders from `values`. */
export function t(text: string, values?: TranslationValues): string {
  // Own keys only: a user's field label such as "constructor" must not find Object's own members.
  const translated = current !== 'ja' && Object.hasOwn(DICTIONARIES[current], text) ? DICTIONARIES[current][text]! : text
  if (!values) return translated
  return translated.replace(/\{(\w+)(?:\|([^{}|]*)\|([^{}|]*))?\}/gu, (whole, name: string, one?: string, many?: string) => {
    if (!(name in values)) return whole
    return one === undefined ? String(values[name]) : `${values[name]} ${Number(values[name]) === 1 ? one : many}`
  })
}

/**
 * The space between two translated sentences shown side by side. Japanese sentences join with no
 * space after 。; English ones need one, or "never sent." and "Refreshed" run together.
 */
export function sentenceGap(): string {
  return current === 'ja' ? '' : ' '
}

/**
 * Marks a text kept in a module-level constant, which is built once at load time and so cannot
 * call t() itself. It returns the text unchanged; translate it where it is shown: t(LABELS[key]).
 */
export function tKey<T extends string>(text: T): T {
  return text
}

export function isLocale(value: unknown): value is Locale {
  return value === 'ja' || value === 'en'
}

/** Japanese when the first preferred OS/browser language is Japanese, English otherwise (also when none is known). */
export function detectLocale(languages: readonly string[]): Locale {
  return languages[0]?.toLowerCase().split('-')[0] === 'ja' ? 'ja' : 'en'
}

/** The language chosen on this device, or the OS language when none was chosen. */
export function readLocale(storage: Pick<Storage, 'getItem'> | null, languages: readonly string[]): Locale {
  let stored: string | null = null
  try { stored = storage?.getItem(LANGUAGE_STORAGE_NAME) ?? null } catch { /* storage blocked: use the OS language */ }
  return isLocale(stored) ? stored : detectLocale(languages)
}

/** Remember the language for this device (it is not part of the encrypted vault, so it works before unlock). */
export function saveLocale(locale: Locale, storage: Pick<Storage, 'setItem'>): void {
  storage.setItem(LANGUAGE_STORAGE_NAME, locale)
}

export function applyDocumentLanguage(locale: Locale, root: { lang: string } | null = typeof document === 'undefined' ? null : document.documentElement): void {
  if (root) root.lang = locale
}

export function getLocale(): Locale {
  return current
}

/** Switch the language for this run, tell every subscribed screen, and set <html lang>. */
export function setLocale(locale: Locale): void {
  if (current !== locale) {
    current = locale
    for (const listener of listeners) listener()
  }
  applyDocumentLanguage(locale)
}

/** Choose a language in the settings window: switch now and keep the choice on this device. */
export function chooseLocale(locale: Locale): void {
  setLocale(locale)
  try { saveLocale(locale, localStorage) } catch { /* kept for this run only */ }
}

function browserLanguages(): readonly string[] {
  return typeof navigator === 'undefined' ? [] : navigator.languages?.length ? navigator.languages : [navigator.language]
}

/**
 * The language tag for writing dates and numbers (Intl, toLocaleString). English is written differently by
 * region (03/04 or 04/03), so English screens follow the browser's own region when its first language is English.
 */
export function formatLocale(locale: Locale, languages: readonly string[]): string {
  const first = languages[0]
  if (locale !== 'en' || !first || !/^en(?:-|$)/iu.test(first)) return locale
  try { return Intl.getCanonicalLocales(first)[0] ?? locale } catch { return locale }
}

/** formatLocale() for the language shown now and this browser. */
export function getFormatLocale(): string {
  return formatLocale(current, browserLanguages())
}

/** Called once at startup, before the first render. */
export function initLocale(): void {
  const storage = typeof localStorage === 'undefined' ? null : localStorage
  setLocale(readLocale(storage, browserLanguages()))
}

/** Call `listener` whenever the language changes. Returns the function that stops it. */
export function subscribe(listener: () => void): () => void {
  listeners.add(listener)
  return () => { listeners.delete(listener) }
}
