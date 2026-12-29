/**
 * The real daemon (dist/daemon.js as a child process, real loopback HTTP, real files) must
 * leave on its own when Key-Vault is updated in place, and must keep running — refusing
 * signing writes — when only the helper was swapped. Real processes and files only.
 */
import { spawn, type ChildProcess } from 'node:child_process'
import { createHash, randomBytes } from 'node:crypto'
import { mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises'
import { createServer } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { afterEach, expect, test } from 'vitest'
import { RELEASE_REPLACED_EXIT_CODE } from '../src/release-watch.js'

const daemonEntry = join(import.meta.dirname, '..', 'dist', 'daemon.js')
const sha256 = (value: string): string => createHash('sha256').update(value).digest('hex')

async function freePort(): Promise<number> {
  const server = createServer()
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', () => resolve()))
  const port = (server.address() as { port: number }).port
  await new Promise<void>((resolve) => server.close(() => resolve()))
  return port
}

async function healthy(port: number): Promise<boolean> {
  try { return (await fetch(`http://127.0.0.1:${port}/v1/health`)).ok } catch { return false }
}

const sleep = (ms: number): Promise<void> => new Promise((resolve) => setTimeout(resolve, ms))

interface Started { child: ChildProcess; port: number; release: string; stderr: () => string; exited: Promise<number | null> }
const cleanups: Array<() => Promise<void>> = []

afterEach(async () => {
  while (cleanups.length > 0) await cleanups.pop()!()
})

async function startPackagedDaemon(): Promise<Started> {
  const workspace = await mkdtemp(join(tmpdir(), 'kv-release-replaced-'))
  const release = join(workspace, 'Key-Vault')
  await mkdir(release)
  await writeFile(join(release, 'key-vault-desktop.exe'), 'desktop-0.1.54')
  const helper = join(release, 'key-vault-atomic-replace.exe')
  await writeFile(helper, 'helper-0.1.54')
  const port = await freePort()
  const child = spawn(process.execPath, [daemonEntry], {
    env: {
      ...process.env,
      KV_BROKER_TOKEN: randomBytes(32).toString('base64url'),
      KV_BROKER_PORT: String(port),
      KV_BROKER_PAIRING_PATH: join(workspace, 'paired-apps.json'),
      KV_BROKER_SIGNING_STATE_PATH: join(workspace, 'signing-queue'),
      KV_BROKER_PACKAGE_ID: sha256('desktop-0.1.54'),
      KV_BROKER_RELEASE_PATH: release,
      KV_BROKER_ATOMIC_REPLACE_PATH: helper,
      KV_BROKER_ATOMIC_REPLACE_SHA256: sha256('helper-0.1.54'),
      KV_BROKER_RELEASE_WATCH_MS: '200',
    },
    stdio: ['ignore', 'ignore', 'pipe'], windowsHide: true,
  })
  let stderr = ''
  child.stderr!.setEncoding('utf8').on('data', (chunk: string) => { stderr += chunk })
  const exited = new Promise<number | null>((resolve) => child.once('exit', (code) => resolve(code)))
  cleanups.push(async () => {
    if (child.exitCode === null) { child.kill(); await exited }
    await rm(workspace, { recursive: true, force: true })
  })
  const started = Date.now()
  while (Date.now() - started < 15_000 && !(await healthy(port))) await sleep(100)
  expect(await healthy(port), `daemon did not come up: ${stderr}`).toBe(true)
  return { child, port, release, stderr: () => stderr, exited }
}

test('exits with the restart code once an in-place KagiHub update has settled', async () => {
  const daemon = await startPackagedDaemon()
  await writeFile(join(daemon.release, 'key-vault-desktop.exe'), 'desktop-0.1.55')
  await writeFile(join(daemon.release, 'key-vault-atomic-replace.exe'), 'helper-0.1.55')
  const code = await Promise.race([daemon.exited, sleep(10_000).then(() => 'timeout' as const)])
  expect(code, daemon.stderr()).toBe(RELEASE_REPLACED_EXIT_CODE)
  expect(daemon.stderr()).toContain('release was replaced')
  expect(await healthy(daemon.port)).toBe(false)
}, 30_000)

test('keeps running and refusing when only the helper was swapped', async () => {
  const daemon = await startPackagedDaemon()
  await writeFile(join(daemon.release, 'key-vault-atomic-replace.exe'), 'swapped-helper')
  await sleep(1_500)
  expect(daemon.child.exitCode).toBeNull()
  expect(await healthy(daemon.port)).toBe(true)
  expect(daemon.stderr()).toContain('signing writes stay refused')
}, 30_000)
