// Shared by the daemon-desktop-parent tests: the installed layout in a temporary folder, and real parents.
import { spawn, type ChildProcess } from 'node:child_process'
import { randomBytes } from 'node:crypto'
import { copyFileSync, linkSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, rmdirSync, symlinkSync, writeFileSync } from 'node:fs'
import { createServer } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'

const brokerRoot = join(import.meta.dirname, '..')
const distSource = join(brokerRoot, 'dist')
export const refusalCode = 78

export const sleep = (ms: number): Promise<void> => new Promise((resolve) => setTimeout(resolve, ms))
export const alive = (pid: number): boolean => { try { process.kill(pid, 0); return true } catch { return false } }

export async function freePort(): Promise<number> {
  const server = createServer()
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', () => resolve()))
  const port = (server.address() as { port: number }).port
  await new Promise<void>((resolve) => server.close(() => resolve()))
  return port
}

export async function healthy(port: number): Promise<boolean> {
  try { return (await fetch(`http://127.0.0.1:${port}/v1/health`)).ok } catch { return false }
}

export async function waitHealthy(port: number, ms = 25_000): Promise<boolean> {
  const started = Date.now()
  while (Date.now() - started < ms) { if (await healthy(port)) return true; await sleep(150) }
  return false
}

export function putExecutable(target: string): void {
  mkdirSync(join(target, '..'), { recursive: true })
  try { linkSync(process.execPath, target) } catch { copyFileSync(process.execPath, target) }
}

interface Layout { workspace: string; root: string }
const workspaces: string[] = []
const links: string[] = []
const pids: number[] = []

/** Stops what the tests started and removes their folders. */
export async function cleanUp(): Promise<void> {
  const started = pids.splice(0)
  for (const pid of started) if (alive(pid)) { try { process.kill(pid) } catch { /* already gone */ } }
  // The folder cannot be removed while a copy of node.exe from it still runs.
  for (let attempt = 0; attempt < 50 && started.some(alive); attempt++) await sleep(200)
  for (const link of links.splice(0)) { try { rmdirSync(link) } catch { /* not there */ } }
  for (const workspace of workspaces.splice(0)) {
    // A virus scanner can hold a just-run exe for a while on a busy PC; a leftover temp folder is not a failed test.
    try { rmSync(workspace, { recursive: true, force: true, maxRetries: 60, retryDelay: 500 }) } catch { /* removed by the next run of the OS temp cleaner */ }
  }
}

/** The installed shape: <root>/broker/dist, <root>/runtime/node.exe, and key-vault-desktop.exe when asked. */
export function installedLayout(label: string, withDesktop: boolean): Layout {
  const workspace = mkdtempSync(join(tmpdir(), `kv-parent-${label}-`))
  workspaces.push(workspace)
  // PowerShell writes its module cache into the current folder when the user's AppData\Local does not exist.
  mkdirSync(join(workspace, 'AppData', 'Local'), { recursive: true })
  const root = join(workspace, 'Key-Vault')
  mkdirSync(join(root, 'broker'), { recursive: true })
  // Not cpSync: on Windows it writes to a garbled folder name when the target path is not ASCII.
  mkdirSync(join(root, 'broker', 'dist'))
  for (const name of readdirSync(distSource)) copyFileSync(join(distSource, name), join(root, 'broker', 'dist', name))
  copyFileSync(join(brokerRoot, 'package.json'), join(root, 'broker', 'package.json'))
  const modules = join(root, 'broker', 'node_modules')
  symlinkSync(join(brokerRoot, 'node_modules'), modules, 'junction')
  links.push(modules)
  putExecutable(join(root, 'runtime', 'node.exe'))
  if (withDesktop) putExecutable(join(root, 'key-vault-desktop.exe'))
  return { workspace, root }
}

/** Really slows or breaks the PowerShell this layout's broker starts: `prefix` runs in it before the shipped script. */
export function prefixHelperScript(layout: Layout, prefix: string): void {
  const file = join(layout.root, 'broker', 'dist', 'windows-peer-lookup.js')
  const source = readFileSync(file, 'utf8')
  const slowed = source.replace(/PEER_LOOKUP_SCRIPT = String\.raw\s*`/u, (start) => `${start}${prefix}\n`)
  if (slowed === source) throw new Error('the helper script was not found in dist')
  writeFileSync(file, slowed)
}

/**
 * Puts every PowerShell that asks for the parent into constrained language mode, where Windows really forbids
 * Add-Type (as a WDAC or AppLocker policy does): the helper ends at once, and a fallback gets no special rights.
 */
export function forbidAddType(layout: Layout): void {
  const constrained = "$ExecutionContext.SessionState.LanguageMode = 'ConstrainedLanguage'"
  prefixHelperScript(layout, constrained)
  const file = join(layout.root, 'broker', 'dist', 'app-identity.js')
  writeFileSync(file, readFileSync(file, 'utf8').replaceAll('`$ErrorActionPreference = "Stop"; $p', (start) => `\`${constrained}; ${start.slice(1)}`))
}

function brokerEnv(workspace: string, port: number, extra: Record<string, string> = {}): NodeJS.ProcessEnv {
  return {
    ...process.env,
    USERPROFILE: workspace, HOME: workspace, LOCALAPPDATA: join(workspace, 'local'),
    KV_BROKER_TOKEN: randomBytes(32).toString('base64url'),
    KV_BROKER_PORT: String(port),
    KV_BROKER_PAIRING_PATH: join(workspace, 'paired-apps.json'),
    KV_BROKER_SIGNING_STATE_PATH: join(workspace, 'signing-queue'),
    ...extra,
  }
}

interface Run { child: ChildProcess; stderr: () => string; exited: Promise<number | null> }

function watch(child: ChildProcess): Run {
  let stderr = ''
  child.stderr?.setEncoding('utf8').on('data', (chunk: string) => { stderr += chunk })
  if (child.pid) pids.push(child.pid)
  return { child, stderr: () => stderr, exited: new Promise((resolve) => child.once('exit', (code) => resolve(code))) }
}

/** The test's own node starts the broker straight away: not the desktop. */
export function startFromTestProcess(layout: Layout, entry: string, port: number, extra: Record<string, string> = {}): Run {
  return watch(spawn(join(layout.root, 'runtime', 'node.exe'), [join(layout.root, 'broker', 'dist', entry)], {
    env: brokerEnv(layout.workspace, port, extra), stdio: ['pipe', 'ignore', 'pipe'], windowsHide: true,
  }))
}

// Runs as the parent. Starts the broker as its child, tells the test the child's pid, and (unless told to leave
// first) stays up while the child lives.
const PARENT_SCRIPT = `
const { spawn } = require('node:child_process')
const fs = require('node:fs')
const [, node, script, mode, log] = process.argv
const err = mode === 'leave' ? fs.openSync(log, 'a') : 'inherit'
// A child that is not detached ends together with its parent on Windows, so "the desktop is gone" needs detached.
const child = spawn(node, [script], { env: process.env, stdio: [mode === 'leave' ? 'ignore' : 'pipe', 'ignore', err], detached: mode === 'leave', windowsHide: true })
console.log(JSON.stringify({ child: child.pid }))
if (mode === 'leave') { child.unref(); setTimeout(() => process.exit(0), 100) }
else child.on('exit', () => process.exit(0))
`

/** A real executable named key-vault-desktop.exe starts the broker as its child. */
export async function startFromDesktop(layout: Layout, entry: string, port: number, options: { desktop?: string; mode?: 'stay' | 'leave'; log?: string } = {}): Promise<Run & { childPid: Promise<number> }> {
  const desktop = options.desktop ?? join(layout.root, 'key-vault-desktop.exe')
  const parent = spawn(desktop, ['-e', PARENT_SCRIPT, join(layout.root, 'runtime', 'node.exe'), join(layout.root, 'broker', 'dist', entry), options.mode ?? 'stay', options.log ?? ''], {
    env: brokerEnv(layout.workspace, port), stdio: ['ignore', 'pipe', 'pipe'], windowsHide: true,
  })
  const run = watch(parent)
  const childPid = new Promise<number>((resolve) => {
    parent.stdout!.setEncoding('utf8').on('data', (line: string) => {
      const pid = (JSON.parse(line.trim().split('\n')[0]!) as { child: number }).child
      pids.push(pid)
      resolve(pid)
    })
  })
  return { ...run, childPid }
}
