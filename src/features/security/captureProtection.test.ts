import { execFileSync } from 'node:child_process'
import { mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { pathToFileURL } from 'node:url'
import { afterAll, describe, expect, it } from 'vitest'
import { contentProtectedFor } from './captureProtection'

const work = mkdtempSync(join(tmpdir(), 'key-vault-capture-protection-'))
afterAll(() => rmSync(work, { recursive: true, force: true }))

// Runs the settings module in a separate Node with a real, file-backed localStorage.
function runWithRealLocalStorage(source: string, file = join(work, crypto.randomUUID() + '.json')): string {
  const moduleUrl = pathToFileURL(join(process.cwd(), 'src/features/security/captureProtection.ts')).href
  return execFileSync(process.execPath, [
    '--experimental-webstorage',
    `--localstorage-file=${file}`,
    '--import', 'tsx', '--input-type=module', '--eval',
    `import * as settings from ${JSON.stringify(moduleUrl)}; ${source}`,
  ], { encoding: 'utf8' }).trim()
}

describe('screen capture protection device setting', () => {
  it('hides the window from capture when nothing has been saved yet', () => {
    expect(runWithRealLocalStorage('process.stdout.write(String(settings.readCaptureProtection()))')).toBe('true')
  })

  it('keeps the choice to show the window in captures across a restart', () => {
    const file = join(work, 'kept.json')
    runWithRealLocalStorage('settings.saveCaptureProtection(false)', file)
    expect(runWithRealLocalStorage('process.stdout.write(String(settings.readCaptureProtection()))', file)).toBe('false')
    runWithRealLocalStorage('settings.saveCaptureProtection(true)', file)
    expect(runWithRealLocalStorage('process.stdout.write(String(settings.readCaptureProtection()))', file)).toBe('true')
  })

  it('falls back to hiding when the saved value is broken', () => {
    const result = runWithRealLocalStorage(`
      localStorage.setItem(settings.CAPTURE_PROTECTION_STORAGE_KEY, '"yes"');
      const a = settings.readCaptureProtection();
      localStorage.setItem(settings.CAPTURE_PROTECTION_STORAGE_KEY, '{not json');
      process.stdout.write(JSON.stringify([a, settings.readCaptureProtection()]));
    `)
    expect(JSON.parse(result)).toEqual([true, true])
  })
})

describe('value handed to the window', () => {
  it('protects the desktop window only while the setting is on', () => {
    expect(contentProtectedFor({ desktop: true, enabled: true })).toBe(true)
    expect(contentProtectedFor({ desktop: true, enabled: false })).toBe(false)
  })

  it('does not touch a window in the web version', () => {
    expect(contentProtectedFor({ desktop: false, enabled: true })).toBeNull()
    expect(contentProtectedFor({ desktop: false, enabled: false })).toBeNull()
  })
})

describe('desktop window configuration', () => {
  it('creates the main window already hidden from capture, before the lock screen is drawn', () => {
    const conf = JSON.parse(readFileSync(join(process.cwd(), 'src-tauri/tauri.conf.json'), 'utf8')) as { app: { windows: { label?: string; contentProtected?: boolean }[] } }
    const main = conf.app.windows.find(window => (window.label ?? 'main') === 'main')
    expect(main?.contentProtected).toBe(true)
  })

  it('lets the main window change its capture protection', () => {
    const capability = JSON.parse(readFileSync(join(process.cwd(), 'src-tauri/capabilities/default.json'), 'utf8')) as { windows: string[]; permissions: string[] }
    expect(capability.windows).toContain('main')
    expect(capability.permissions).toContain('core:window:allow-set-content-protected')
  })
})
