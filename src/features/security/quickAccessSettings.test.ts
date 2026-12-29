import { execFileSync } from 'node:child_process'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { pathToFileURL } from 'node:url'
import { afterAll, describe, expect, it } from 'vitest'

const work = mkdtempSync(join(tmpdir(), 'key-vault-quick-access-'))
afterAll(() => rmSync(work, { recursive: true, force: true }))

function runWithRealLocalStorage(source: string): string {
  const moduleUrl = pathToFileURL(join(process.cwd(), 'src/features/security/quickAccessSettings.ts')).href
  return execFileSync(process.execPath, [
    '--experimental-webstorage',
    `--localstorage-file=${join(work, crypto.randomUUID() + '.json')}`,
    '--import', 'tsx', '--input-type=module', '--eval',
    `import * as settings from ${JSON.stringify(moduleUrl)}; ${source}`,
  ], { encoding: 'utf8' }).trim()
}

describe('quick access device settings', () => {
  it('reads and writes the shortcut and minimize/tray locking through real localStorage', () => {
    const result = runWithRealLocalStorage(`
      settings.saveQuickAccessSettings({ enabled: false, shortcut: 'Ctrl+Alt+Q', autoTypeEnabled: false, autoTypeShortcut: 'Ctrl+Shift+F3', summonEnabled: false, summonShortcut: 'Ctrl+Alt+K', lockOnMinimize: true, lockOnTray: true });
      process.stdout.write(JSON.stringify(settings.readQuickAccessSettings()));
    `)
    expect(JSON.parse(result)).toEqual({ enabled: false, shortcut: 'Ctrl+Alt+Q', autoTypeEnabled: false, autoTypeShortcut: 'Ctrl+Shift+F3', summonEnabled: false, summonShortcut: 'Ctrl+Alt+K', lockOnMinimize: true, lockOnTray: true })
  })

  it('uses the default shortcut while retaining valid independent settings when only the shortcut is broken', () => {
    const result = runWithRealLocalStorage(`
      localStorage.setItem(settings.QUICK_ACCESS_STORAGE_KEY, JSON.stringify({ enabled: true, shortcut: 'Control and maybe space', lockOnMinimize: true }));
      process.stdout.write(JSON.stringify(settings.readQuickAccessSettings()));
    `)
    expect(JSON.parse(result)).toEqual({ enabled: true, shortcut: 'Ctrl+Shift+Space', autoTypeEnabled: true, autoTypeShortcut: 'Ctrl+Alt+A', summonEnabled: true, summonShortcut: 'Ctrl+Shift+K', lockOnMinimize: true, lockOnTray: false })
  })

  it('uses every default when the saved value is not readable JSON', () => {
    const result = runWithRealLocalStorage(`
      localStorage.setItem(settings.QUICK_ACCESS_STORAGE_KEY, '{');
      process.stdout.write(JSON.stringify(settings.readQuickAccessSettings()));
    `)
    expect(JSON.parse(result)).toEqual({ enabled: true, shortcut: 'Ctrl+Shift+Space', autoTypeEnabled: true, autoTypeShortcut: 'Ctrl+Alt+A', summonEnabled: true, summonShortcut: 'Ctrl+Shift+K', lockOnMinimize: false, lockOnTray: false })
  })
})
