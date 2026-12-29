// Shows a text that came from the desktop side (Rust) in the language of the screen.
// Rust sends finished Japanese sentences, some with a value already filled in, so the text is matched
// against the templates of enNative.ts. A text with no match is shown as it came.
import { enNative } from './enNative.ts'
import { t } from './translate.ts'

const escaped = (text: string) => text.replace(/[.*+?^${}()|[\]\\]/gu, '\\$&')

const TEMPLATES = Object.keys(enNative).filter(key => key.includes('{')).map(key => {
  const names = [...key.matchAll(/\{(\w+)\}/gu)].map(match => match[1]!)
  return { key, names, pattern: new RegExp(`^${key.split(/\{\w+\}/u).map(escaped).join('([\\s\\S]+?)')}$`, 'u') }
})

function one(message: string): string {
  if (Object.hasOwn(enNative, message)) return t(message)
  for (const { key, names, pattern } of TEMPLATES) {
    const match = pattern.exec(message)
    if (match) return t(key, Object.fromEntries(names.map((name, index) => [name, match[index + 1]!])))
  }
  // last_error() in client_certificate.rs adds the Windows error number after the sentence.
  const numbered = /^(.+)( \(Windows error \w+\))$/u.exec(message)
  return numbered && Object.hasOwn(enNative, numbered[1]!) ? t(numbered[1]!) + numbered[2] : message
}

/** Several failures arrive joined with ' / ' (removing more than one certificate). */
export function nativeText(message: string): string {
  const whole = one(message)
  return whole === message ? message.split(' / ').map(one).join(' / ') : whole
}
