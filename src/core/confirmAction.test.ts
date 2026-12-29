import { readFileSync, readdirSync, statSync } from 'node:fs'
import { join } from 'node:path'
import { describe, expect, it } from 'vitest'

const SRC = new URL('..', import.meta.url).pathname.replace(/^\/([A-Za-z]:)/u, '$1')

function sources(dir: string): string[] {
  return readdirSync(dir).flatMap(name => {
    const path = join(dir, name)
    if (statSync(path).isDirectory()) return sources(path)
    return /\.(ts|tsx)$/u.test(name) && !/\.test\./u.test(name) ? [path] : []
  })
}

// 2026-12-04 19:3x: in the desktop app window.confirm returns a Promise at once (tauri-plugin-dialog's
// replacement calls a command the plugin does not have), so `!window.confirm(...)` never stopped
// anything and the extension trust question counted as "allowed" without a dialog.
describe('confirmations in the app', () => {
  it('go through confirmAction, never window.confirm directly', () => {
    const offenders = sources(SRC)
      .filter(path => !path.endsWith(join('core', 'confirmAction.ts')))
      .flatMap(path => readFileSync(path, 'utf8').split('\n')
        .map((line, index) => ({ path, line: index + 1, text: line }))
        .filter(row => /window\.confirm\(/u.test(row.text)))
      .map(row => `${row.path.slice(SRC.length)}:${row.line}`)
    expect(offenders).toEqual([])
  })

  it('asks the dialog plugin the way its own confirm does, and the window may call it', () => {
    const helper = readFileSync(join(SRC, 'core', 'confirmAction.ts'), 'utf8')
    expect(helper).toContain("invoke<string>('plugin:dialog|message'")
    expect(helper).toContain("buttons: 'OkCancel'")
    expect(helper).toContain("answer === 'Ok'")
    const capability = JSON.parse(readFileSync(join(SRC, '..', 'src-tauri', 'capabilities', 'default.json'), 'utf8'))
    expect(capability.permissions).toContain('dialog:allow-message')
  })
})
