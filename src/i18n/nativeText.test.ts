// Run on its own: npx vitest run src/i18n/nativeText.test.ts
import { readFileSync } from 'node:fs'
import { fileURLToPath } from 'node:url'
import { afterEach, describe, expect, it } from 'vitest'
import { enNative } from './enNative'
import { nativeText } from './nativeText'
import { setLocale } from './translate'
import { JAPANESE } from './untranslatedCount'

// The Rust files whose texts reach a screen as they are.
const RUST_FILES = ['passkey_provider_setup.rs', 'desktop_auto_type.rs', 'global_shortcut.rs', 'ssh_agent.rs', 'client_certificate.rs']

function japaneseTexts(file: string): string[] {
  const source = readFileSync(fileURLToPath(new URL(`../../src-tauri/src/${file}`, import.meta.url)), 'utf8')
  // Drop every item marked for tests: from the attribute to the closing brace with the same indent.
  const product = source.replace(/\r/gu, '').replace(/^( *)#\[cfg\((?:all\()?(?:windows, )?test\b.*\)\]\n[\s\S]*?^\1\}$/gmu, '')
  return product.split(/\r?\n/u)
    .filter(line => !/^\s*\/\//u.test(line) && !line.includes('eprintln!') && !line.includes('.expect('))
    .flatMap(line => [...line.matchAll(/"((?:[^"\\]|\\.)*)"/gu)].map(match => match[1]!))
    .filter(text => JAPANESE.test(text))
    .map(text => text.replace(/\{(\w+):[^}]*\}/gu, '{$1}'))
}

afterEach(() => setLocale('ja'))

describe('nativeText', () => {
  it.each(RUST_FILES)('has English for every Japanese text of %s', file => {
    const texts = japaneseTexts(file)
    expect(texts.length).toBeGreaterThan(4)
    expect(texts.filter(text => !(text in enNative))).toEqual([])
  })

  it('leaves the text alone in Japanese', () => {
    expect(nativeText('SSH agent は待ち受けています。')).toBe('SSH agent は待ち受けています。')
  })

  it('translates whole, filled-in, numbered and joined texts', () => {
    setLocale('en')
    expect(nativeText('SSH agent は待ち受けています。')).toBe('The SSH agent is running.')
    expect(nativeText('Ctrl+Shift+K は他のアプリが使っているため登録できません。別のキーを選んでください。'))
      .toBe('Ctrl+Shift+K is used by another app and can\'t be registered. Choose another key.')
    expect(nativeText('証明書を Windows から外せません (Windows error 5)')).toBe('Couldn\'t remove the certificate from Windows (Windows error 5)')
    expect(nativeText('証明書を探せません (Windows error 0x00000005) / PFX が大きすぎます。'))
      .toBe('Couldn\'t search for the certificate (Windows error 0x00000005) / The PFX is too large.')
    expect(nativeText('SOME_CODE')).toBe('SOME_CODE')
  })
})
