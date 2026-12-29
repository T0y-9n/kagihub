import assert from 'node:assert/strict'
import { execFile, spawn } from 'node:child_process'
import { once } from 'node:events'
import { existsSync } from 'node:fs'
import { access, copyFile, mkdir, mkdtemp, readFile, rename, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { promisify } from 'node:util'
import test from 'node:test'

// The NSIS setup force-closes a running Key-Vault, so the app's own stop-on-exit never runs and the broker it
// started keeps "<install>\runtime\node.exe" open; the setup then fails with "Error opening file for writing".
// This builds a tiny installer from the real hook file with the real makensis, runs it against a temporary
// install folder, and watches real processes: the node started from that runtime folder must be gone, and a
// node started from anywhere else must keep running.
const execFileAsync = promisify(execFile)
const hooks = fileURLToPath(new URL('../src-tauri/windows/native-host-hooks.nsh', import.meta.url))
const makensis = join(process.env.LOCALAPPDATA ?? '', 'tauri', 'NSIS', 'makensis.exe')

function alive(pid) {
  try { process.kill(pid, 0); return true } catch { return false }
}

test('NSIS の入れる前の差し込みが、入れる先の runtime の node だけを止める', { skip: process.platform !== 'win32' }, async t => {
  const root = await mkdtemp(join(tmpdir(), 'kv-nsis-preinstall-'))
  const children = []
  t.after(async () => {
    for (const child of children) if (alive(child.pid)) child.kill()
    await rm(root, { recursive: true, force: true, maxRetries: 10, retryDelay: 200 })
  })
  const installDir = join(root, 'Key-Vault')
  await mkdir(join(installDir, 'runtime'), { recursive: true })
  const ownedNode = join(installDir, 'runtime', 'node.exe')
  const otherNode = join(root, 'other-node.exe')
  await copyFile(process.execPath, ownedNode)
  await copyFile(process.execPath, otherNode)
  const keepAlive = ['-e', 'setInterval(() => {}, 1000)']
  const owned = spawn(ownedNode, keepAlive, { stdio: 'ignore', windowsHide: true })
  const other = spawn(otherNode, keepAlive, { stdio: 'ignore', windowsHide: true })
  children.push(owned, other)
  await new Promise(resolve => setTimeout(resolve, 500))
  assert.ok(alive(owned.pid) && alive(other.pid), '試験の node が立たなかった')

  const script = join(root, 'preinstall.nsi')
  const installer = join(root, 'preinstall.exe')
  await writeFile(script, [
    'Unicode true',
    '!include LogicLib.nsh',
    `!include "${hooks}"`,
    `OutFile "${installer}"`,
    'RequestExecutionLevel user',
    'SilentInstall silent',
    `InstallDir "${installDir}"`,
    'Section',
    '  !insertmacro NSIS_HOOK_PREINSTALL',
    'SectionEnd',
    '',
  ].join('\r\n'), 'utf8')
  await execFileAsync(makensis, ['/V2', script], { windowsHide: true })
  await execFileAsync(installer, ['/S'], { windowsHide: true, timeout: 60_000 })

  for (let attempt = 0; attempt < 40 && alive(owned.pid); attempt++) await new Promise(resolve => setTimeout(resolve, 250))
  assert.equal(alive(owned.pid), false, '入れる先の runtime の node が残っている')
  assert.equal(alive(other.pid), true, '入れる先の外の node まで止めた')
})

const adapterImage = process.env.KEY_VAULT_TEST_ADAPTER_EXE

test('NSIS が旧専用接続の再起動を防ぎ、更新成功と中断の両方で起動可能に戻す', {
  skip: process.platform !== 'win32' || (!adapterImage && 'KEY_VAULT_TEST_ADAPTER_EXE に梱包済み専用接続の実行ファイルを指定する'),
}, async t => {
  const root = await mkdtemp(join(tmpdir(), 'kv-nsis-adapter-'))
  const installDir = join(root, 'Key-Vault')
  const connectors = join(installDir, 'connectors')
  const adapter = join(connectors, 'code-rei-adapter-host.exe')
  const otherAdapter = join(root, 'code-rei-adapter-host.exe')
  await mkdir(connectors, { recursive: true })
  await copyFile(adapterImage, adapter)
  await copyFile(adapterImage, otherAdapter)
  const children = []
  t.after(async () => {
    for (const child of children) {
      if (alive(child.pid)) {
        child.kill()
        await once(child, 'exit')
      }
    }
    await rm(root, { recursive: true, force: true, maxRetries: 10, retryDelay: 200 })
  })
  async function startAdapter(path) {
    const child = spawn(path, { windowsHide: true })
    children.push(child)
    await once(child, 'spawn')
    assert.ok(alive(child.pid))
    return child
  }

  const source = join(root, 'preinstall.nsi')
  const setup = join(root, 'preinstall.exe')
  async function buildSetup(steps) {
    await writeFile(source, [
      'Unicode true',
      '!include LogicLib.nsh',
      'RequestExecutionLevel user',
      'SilentInstall silent',
      '!include "' + hooks + '"',
      'OutFile "' + setup + '"',
      'InstallDir "' + installDir + '"',
      'Section',
      '  SetOutPath "$INSTDIR\\connectors"',
      '  !insertmacro NSIS_HOOK_PREINSTALL',
      '  IfFileExists "' + adapter + '" 0 +3',
      '    SetErrorLevel 42',
      '    Abort',
      ...steps,
      'SectionEnd',
      '',
    ].join('\r\n'), 'utf8')
    await execFileAsync(makensis, ['/V2', source], { windowsHide: true })
  }

  const other = await startAdapter(otherAdapter)
  const interrupted = await startAdapter(adapter)
  await buildSetup(['  Abort'])
  const install = () => execFileAsync(setup, ['/S'], { windowsHide: true, timeout: 60_000 })
  await assert.rejects(install(),
    error => error.code === 2, '展開直前に旧専用接続が起動可能な場所に残っている')
  assert.equal(alive(interrupted.pid), false, '旧専用接続が終了していない')
  assert.deepEqual(await readFile(adapter), await readFile(adapterImage), '中断時に旧専用接続を復元できなかった')

  const replaced = await startAdapter(adapter)
  await buildSetup([
    '  File /oname=code-rei-adapter-host.exe "' + adapterImage + '"',
    '  !insertmacro KEY_VAULT_FINISH_IMAGE_UPDATES',
  ])
  await install()
  assert.equal(alive(replaced.pid), false, '更新前の専用接続が終了していない')
  assert.equal(alive(other.pid), true, '導入先の外の専用接続まで止めた')
  assert.deepEqual(await readFile(adapter), await readFile(adapterImage))
  await assert.rejects(access(adapter + '.nsis-old'), { code: 'ENOENT' })
  await startAdapter(adapter)
})

// --- runtime\node.exe is held by MCP clients that start it again the moment it is stopped ---
// A PC can have many `runtime\node.exe ... windows-mcp-launcher.js` processes run for Claude and Codex;
// stopping them only lets the client start them again before the setup writes the file ("Error opening file
// for writing"). The hook must rename the image first (a running image can be renamed, and the client then
// finds no file to start), stop every process on the old and the new name, and put the old file back if the
// install fails. Everything below happens in a temporary install folder. A setup built here never uses the
// real install names.
const nodeImage = 'runtime\\node.exe'
const nodeBackup = nodeImage + '.nsis-old'
const finishMacro = /!macro (KEY_VAULT_FINISH_\w+)/u.exec(await readFile(hooks, 'utf8'))?.[1] ?? 'KEY_VAULT_FINISH_MISSING'

// Plays the MCP clients: starts <image> eight times and starts each one again the instant it exits or fails to start.
// A customer leaves when this supervisor does, so a test only has to stop the supervisor it started.
const supervisorSource = `
import { spawn } from 'node:child_process'
import { appendFileSync } from 'node:fs'
const [image, pidsFile, count] = process.argv.slice(2)
const owner = process.pid
const leaveWithOwner = 'setInterval(() => { try { process.kill(' + owner + ', 0) } catch { process.exit(0) } }, 300)'
function start(slot) {
  let again = false
  const next = (delay) => { if (!again) { again = true; setTimeout(() => start(slot), delay) } }
  let child
  try { child = spawn(image, ['-e', leaveWithOwner], { stdio: 'ignore', windowsHide: true }) } catch { return next(20) }
  child.once('error', () => next(20))
  child.once('exit', () => next(0))
  if (child.pid) appendFileSync(pidsFile, child.pid + '\\n')
}
process.on('uncaughtException', (error) => { appendFileSync(pidsFile + '.crash', String(error) + '\\n'); process.exit(1) })
for (let slot = 0; slot < Number(count); slot++) start(slot)
setInterval(() => {}, 1000)
`

async function nodeInstallTrial(t, { oldNode = true, stale = false, staleRunning = false, connector = false, failAfterHook = false }) {
  const root = await mkdtemp(join(tmpdir(), 'kv-nsis-node-'))
  const installDir = join(root, 'Key-Vault')
  const image = join(installDir, nodeImage)
  const backup = join(installDir, nodeBackup)
  const pidsFile = join(root, 'customer-pids.txt')
  const outsideNode = join(root, 'outside-node.exe')
  const newNode = join(root, 'new-node.exe')
  await mkdir(join(installDir, 'runtime'), { recursive: true })
  await copyFile(process.execPath, outsideNode)
  const oldBytes = await readFile(process.execPath)
  await writeFile(newNode, Buffer.concat([oldBytes, Buffer.from('\nkey-vault-new-runtime')]))
  let staleProcess
  if (staleRunning) {
    // The state an install leaves when it was cut off after the rename: the old program still runs under the old name.
    await copyFile(process.execPath, image)
    staleProcess = spawn(image, ['-e', 'setInterval(() => {}, 1000)'], { stdio: 'ignore', windowsHide: true })
    await once(staleProcess, 'spawn')
    await rename(image, backup)
  }
  if (oldNode) await copyFile(process.execPath, image)
  const connectorImage = join(installDir, 'connectors', 'code-rei-adapter-host.exe')
  if (connector) {
    await mkdir(join(installDir, 'connectors'))
    await writeFile(connectorImage, 'the connector that was installed')
  }
  if (stale) await writeFile(backup, 'left over from an install that was cut off')
  await writeFile(join(root, 'supervisor.mjs'), supervisorSource, 'utf8')
  await writeFile(pidsFile, '')
  let supervisor
  t.after(async () => {
    for (const child of [supervisor, staleProcess]) if (child && alive(child.pid)) { child.kill(); await once(child, 'exit') }
    await rm(root, { recursive: true, force: true, maxRetries: 40, retryDelay: 250 })
  })
  const customerPids = async () => (await readFile(pidsFile, 'utf8')).split('\n').filter(Boolean).map(Number)
  if (oldNode) {
    supervisor = spawn(outsideNode, [join(root, 'supervisor.mjs'), image, pidsFile, '8'], { stdio: 'ignore', windowsHide: true })
    for (let attempt = 0; attempt < 300 && (await customerPids()).length < 8; attempt++) await new Promise(resolve => setTimeout(resolve, 100))
    assert.ok((await customerPids()).length >= 8, '試験の客が立たなかった')
  }
  const before = await customerPids()

  const source = join(root, 'setup.nsi')
  const setup = join(root, 'setup.exe')
  await writeFile(source, [
    'Unicode true',
    '!include LogicLib.nsh',
    'RequestExecutionLevel user',
    'SilentInstall silent',
    `!include "${hooks}"`,
    `OutFile "${setup}"`,
    `InstallDir "${installDir}"`,
    'Section',
    '  SetOutPath "$INSTDIR\\runtime"',
    '  !insertmacro NSIS_HOOK_PREINSTALL',
    '  IfFileExists "' + image + '" 0 +3',
    '    SetErrorLevel 42',
    '    Abort',
    ...(failAfterHook ? ['  Abort'] : [
      '  Sleep 500',
      '  File /oname=node.exe "' + newNode + '"',
      '  !insertmacro ' + finishMacro,
    ]),
    'SectionEnd',
    '',
  ].join('\r\n'), 'utf8')
  // This setup never defines the installer's own CheckIfAppIsRunning, so it cannot stop anything by name.
  await execFileAsync(makensis, ['/V2', source], { windowsHide: true })
  const install = () => execFileAsync(setup, ['/S'], { windowsHide: true, timeout: 60_000 })
  return { image, backup, newNode, before, install, connectorImage, stalePid: staleProcess?.pid, supervisorPid: () => supervisor?.pid, oldBytes, crash: () => readFile(pidsFile + '.crash', 'utf8').catch(() => '')}
}

const nodeOptions = { skip: process.platform !== 'win32' || (!existsSync(makensis) && 'makensis が無い') }

test('NSIS が、止めても起こし直される runtime の node を、名前を替えてから止めて入れ替える', nodeOptions, async t => {
  const trial = await nodeInstallTrial(t, {})
  await trial.install()
  assert.deepEqual(await readFile(trial.image), await readFile(trial.newNode), '新しい node.exe が入っていない')
  await assert.rejects(access(trial.backup), { code: 'ENOENT' }, '古い名前の node が残っている')
  for (const pid of trial.before) assert.equal(alive(pid), false, `更新前の客 ${pid} が残っている`)
  assert.equal(alive(trial.supervisorPid()), true, '入れる先の外の node まで止めた ' + await trial.crash())
})

test('NSIS は node.exe が無い初めての入れでも、前回の古い名前が残っていても通る', nodeOptions, async t => {
  const first = await nodeInstallTrial(t, { oldNode: false })
  await first.install()
  assert.deepEqual(await readFile(first.image), await readFile(first.newNode))
  await assert.rejects(access(first.backup), { code: 'ENOENT' })
  const stale = await nodeInstallTrial(t, { stale: true })
  await stale.install()
  assert.deepEqual(await readFile(stale.image), await readFile(stale.newNode))
  await assert.rejects(access(stale.backup), { code: 'ENOENT' }, '前回の古い名前が残っている')
  const cutOff = await nodeInstallTrial(t, { oldNode: false, stale: true })
  await cutOff.install()
  assert.deepEqual(await readFile(cutOff.image), await readFile(cutOff.newNode))
  await assert.rejects(access(cutOff.backup), { code: 'ENOENT' })
})

test('NSIS は入れるのに失敗したら、runtime の node を元の名前と中身へ戻す', nodeOptions, async t => {
  const trial = await nodeInstallTrial(t, { failAfterHook: true })
  await assert.rejects(trial.install(), error => error.code === 2, '展開直前に旧 node が起動できる場所に残っている')
  for (const pid of trial.before) assert.equal(alive(pid), false, `更新前の客 ${pid} が残っている`)
  assert.deepEqual(await readFile(trial.image), trial.oldBytes, '元の node.exe に戻っていない')
  await assert.rejects(access(trial.backup), { code: 'ENOENT' })
})

test('NSIS は、中断した前回の古い名前の node がまだ動いていて node.exe も在る時も、止めてから入れ替える', nodeOptions, async t => {
  const trial = await nodeInstallTrial(t, { staleRunning: true })
  assert.equal(alive(trial.stalePid), true, '古い名前の node が立っていない')
  await trial.install()
  assert.equal(alive(trial.stalePid), false, '古い名前の node が残っている')
  assert.deepEqual(await readFile(trial.image), await readFile(trial.newNode), '新しい node.exe が入っていない')
  await assert.rejects(access(trial.backup), { code: 'ENOENT' })
  assert.equal(alive(trial.supervisorPid()), true, '入れる先の外の node まで止めた')
})

test('NSIS は途中で止まったら、専用接続と node の両方を元の名前へ戻す', nodeOptions, async t => {
  const connectorBytes = Buffer.from('the connector that was installed')
  const afterHook = await nodeInstallTrial(t, { connector: true, failAfterHook: true })
  await assert.rejects(afterHook.install(), error => error.code === 2)
  assert.deepEqual(await readFile(afterHook.connectorImage), connectorBytes, '専用接続が戻っていない')
  assert.deepEqual(await readFile(afterHook.image), afterHook.oldBytes, 'node.exe が戻っていない')

  // The connector is already moved aside when the node cannot be: another program holds the file without sharing renames.
  const held = await nodeInstallTrial(t, { connector: true })
  const holder = spawn('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command',
    `$f = [IO.File]::Open('${held.image}', 'Open', 'Read', 'Read'); [Console]::Out.WriteLine('held'); Start-Sleep -Seconds 120`],
  { stdio: ['ignore', 'pipe', 'inherit'], windowsHide: true })
  try {
    await once(holder.stdout, 'data')
    await assert.rejects(held.install(), error => error.code === 2)
    assert.deepEqual(await readFile(held.connectorImage), connectorBytes, '専用接続が戻っていない')
    assert.deepEqual(await readFile(held.image), held.oldBytes)
    for (const name of [held.backup, held.connectorImage + '.nsis-old']) await assert.rejects(access(name), { code: 'ENOENT' })
  } finally {
    if (alive(holder.pid)) { holder.kill(); await once(holder, 'exit') }
  }
})
