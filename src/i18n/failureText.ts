import { getLocale } from './translate.ts'

const JAPANESE = /[ぁ-ヿ一-鿿]/u
const CODE = /^[A-Z0-9_:.-]+$/

/**
 * The reason to show a person. Errors written for them carry the display language; anything else
 * (a browser error, an internal assertion, a code) says nothing useful, so the caller's own words are shown.
 */
export function failureText(error: unknown, fallback: string): string {
  if (!(error instanceof Error) || !error.message) return fallback
  if (getLocale() === 'ja') return JAPANESE.test(error.message) ? error.message : fallback
  const internal = error instanceof DOMException || error instanceof TypeError || error instanceof SyntaxError || error instanceof RangeError
  return internal || CODE.test(error.message) || JAPANESE.test(error.message) ? fallback : error.message
}
