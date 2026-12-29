import { execFileSync } from 'node:child_process'
import { expect, it } from 'vitest'
import { FILL_INJECT_SCRIPT, LOGIN_INJECT_SCRIPT } from '../src/fill-inject.js'
import { windowsSystemTool } from '../src/windows-system-tools.js'

// Compiles only the declaration part of the script. No key is sent.
function inputLayout(script: string): string {
  const declaration = script.slice(0, script.indexOf('$reader ='))
  const className = /public static class (\w+)/u.exec(declaration)![1]
  const measure = [
    declaration,
    `$input_type = [${className}].GetNestedType('INPUT', [Reflection.BindingFlags]'Public,NonPublic')`,
    '[Console]::Out.Write("$([IntPtr]::Size) $([Runtime.InteropServices.Marshal]::SizeOf([type]$input_type))")',
  ].join('\n')
  return execFileSync(windowsSystemTool('powershell.exe'), ['-NoProfile', '-NonInteractive', '-Command', measure], { encoding: 'utf8', windowsHide: true })
}

// SendInput refuses the call when cbSize is not the size of the Windows INPUT structure.
it.runIf(process.platform === 'win32').each([['fill', FILL_INJECT_SCRIPT], ['login', LOGIN_INJECT_SCRIPT]])(
  'the %s script declares INPUT with the size Windows uses', (_name, script) => {
    expect(['8 40', '4 28']).toContain(inputLayout(script))
  }, 60_000)
