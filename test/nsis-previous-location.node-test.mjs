import assert from 'node:assert/strict'
import { execFile } from 'node:child_process'
import { randomUUID } from 'node:crypto'
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { promisify } from 'node:util'
import test from 'node:test'

// The publisher is part of the registry key that remembers the install folder. The public build names another
// publisher than the in-house one, so it must still find the folder of a version installed under the old name:
// an empty folder is handed to the earlier uninstaller. This compiles the real function with the real makensis.
const run = promisify(execFile)
const makensis = join(process.env.LOCALAPPDATA ?? '', 'tauri', 'NSIS', 'makensis.exe')
const template = await readFile(new URL('../src-tauri/windows/installer.nsi', import.meta.url), 'utf8')
const reg = (...args) => run('reg.exe', args, { windowsHide: true })

test('the public installer finds a version installed under the earlier publisher', { skip: process.platform !== 'win32' }, async t => {
  const root = await mkdtemp(join(tmpdir(), 'kv-nsis-location-'))
  const product = `kv-test-${randomUUID()}`
  const oldKey = `HKCU\\Software\\Ryuko\\${product}`
  const newKey = `HKCU\\Software\\T0y-9n\\${product}`
  t.after(async () => {
    for (const key of [oldKey, newKey]) await reg('delete', key, '/f').catch(() => {})
    await rm(root, { recursive: true, force: true })
  })
  const pieces = [
    template.match(/^!macro ReadPreviousLocation$[\s\S]*?^!macroend$/m)?.[0],
    template.match(/^Function RestorePreviousInstallLocation$[\s\S]*?^FunctionEnd$/m)?.[0],
  ].filter(Boolean)
  const output = join(root, 'folder.txt')
  const script = join(root, 'location.nsi')
  const exe = join(root, 'location.exe')
  await writeFile(script, [
    'Unicode true', '!include LogicLib.nsh', '!include x64.nsh', 'RequestExecutionLevel user', 'SilentInstall silent',
    `!define PRODUCTNAME "${product}"`, '!define MANUKEY "Software\\T0y-9n"', '!define MANUPRODUCTKEY "${MANUKEY}\\${PRODUCTNAME}"',
    '!define EARLIERPRODUCTKEY "Software\\Ryuko\\${PRODUCTNAME}"',
    `OutFile "${exe}"`, 'InstallDir "C:\\default"', ...pieces,
    'Section', '  SetShellVarContext current', '  Call RestorePreviousInstallLocation',
    `  FileOpen $0 "${output}" w`, '  FileWrite $0 "$INSTDIR"', '  FileClose $0', 'SectionEnd', '',
  ].join('\r\n'), 'utf8')
  await run(makensis, ['/V2', script], { windowsHide: true })
  const found = async () => { await run(exe, ['/S'], { windowsHide: true, timeout: 30_000 }); return readFile(output, 'utf8') }

  assert.equal(await found(), 'C:\\default')
  await reg('add', oldKey, '/ve', '/d', 'C:\\earlier', '/f')
  assert.equal(await found(), 'C:\\earlier')
  await reg('add', newKey, '/ve', '/d', 'C:\\newer', '/f')
  assert.equal(await found(), 'C:\\newer')
})

test('the step that runs the earlier uninstaller looks in the same places', () => {
  const step = template.slice(template.indexOf('reinst_uninstall:'), template.indexOf('_?=$4'))
  assert.match(step, /!insertmacro ReadPreviousLocation/)
})

test('an MSI package of either publisher is recognized as the earlier version', { skip: process.platform !== 'win32' }, async t => {
  const root = await mkdtemp(join(tmpdir(), 'kv-nsis-msi-'))
  const product = `kv-test-${randomUUID()}`
  const uninstall = `Software\\${product}\\Uninstall`
  t.after(async () => {
    await reg('delete', `HKCU\\Software\\${product}`, '/f').catch(() => {})
    await rm(root, { recursive: true, force: true })
  })
  // The real search, pointed at a key of its own: writing below HKLM would need administrator rights.
  const search = template.slice(template.indexOf('  StrCpy $0 0\n  wix_loop:'.replace('\n', template.includes('\r\n') ? '\r\n' : '\n')), template.indexOf('  wix_loop_done:'))
    .replaceAll('HKLM "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall', `HKCU "${uninstall}`)
  assert.match(search, /EnumRegKey \$1 HKCU/)
  const output = join(root, 'found.txt'), script = join(root, 'msi.nsi'), exe = join(root, 'msi.exe')
  await writeFile(script, [
    'Unicode true', '!include LogicLib.nsh', '!include StrFunc.nsh', '${StrCase}', '${StrLoc}', 'RequestExecutionLevel user', 'SilentInstall silent',
    `!define PRODUCTNAME "${product}"`, '!define MANUFACTURER "T0y-9n"', 'Var WixMode', `OutFile "${exe}"`,
    'Section', '  StrCpy $WixMode 0', search, '  wix_loop_done:', '  compare_version:',
    `  FileOpen $0 "${output}" w`, '  FileWrite $0 "$WixMode"', '  FileClose $0', 'SectionEnd', '',
  ].join('\r\n'), 'utf8')
  await run(makensis, ['/V2', script], { windowsHide: true })
  const found = async publisher => {
    const key = `HKCU\\${uninstall}\\package`
    for (const [name, value] of [['DisplayName', product], ['Publisher', publisher], ['UninstallString', 'MsiExec.exe /X{0}']]) {
      await reg('add', key, '/v', name, '/d', value, '/f')
    }
    await run(exe, ['/S'], { windowsHide: true, timeout: 30_000 })
    return readFile(output, 'utf8')
  }
  assert.equal(await found('Someone else'), '0')
  assert.equal(await found('T0y-9n'), '1')
  assert.equal(await found('Ryuko'), '1')
})

test('the box that deletes the app data says that the saved passwords go with it', () => {
  assert.match(template, /CreateWindowEx\([^\n]*w "[^"]*vault[^"]*saved password/)
})
