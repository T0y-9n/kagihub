/**
 * [KV-BROKER-7341-OWNERSHIP-20261214] An installed broker opens its port only when the desktop that sits beside it
 * started it. On 2026-12-12 an old Mail-Thunder started a broker and the real desktop could never own 7341 again.
 *
 * Real processes only: a temporary copy of the installed layout (broker/dist, runtime/node.exe, key-vault-desktop.exe),
 * the real daemon started on a free port, and a parent that really is an executable called key-vault-desktop.exe
 * (a copy of node.exe). The answer comes from the real OS through the real long-lived PowerShell helper.
 */
import { existsSync, mkdirSync, readFileSync, utimesSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { afterEach, describe, expect, it } from 'vitest'
import {
  alive, cleanUp, freePort, healthy, installedLayout, putExecutable, refusalCode, sleep, startFromDesktop, startFromTestProcess, waitHealthy,
} from './desktop-parent-harness.js'

const entries = ['daemon.js', 'index.js'] as const

afterEach(cleanUp)

describe.runIf(process.platform === 'win32').each(entries)('installed %s', (entry) => {
  it('opens its port when the key-vault-desktop.exe beside it started it', async () => {
    const layout = installedLayout('ok', true)
    const port = await freePort()
    const run = await startFromDesktop(layout, entry, port)
    expect(await waitHealthy(port), `did not come up: ${run.stderr()}`).toBe(true)
  }, 60_000)

  it('still opens when the desktop path differs only in letter case', async () => {
    const layout = installedLayout('case', true)
    const port = await freePort()
    const run = await startFromDesktop(layout, entry, port, { desktop: join(layout.root, 'key-vault-desktop.exe').toUpperCase() })
    expect(await waitHealthy(port), `did not come up: ${run.stderr()}`).toBe(true)
  }, 60_000)

  it('refuses with 78 and never opens the port when any other process started it', async () => {
    const layout = installedLayout('other', true)
    const port = await freePort()
    const run = startFromTestProcess(layout, entry, port)
    const code = await Promise.race([run.exited, sleep(30_000).then(() => 'timeout' as const)])
    expect(code, run.stderr()).toBe(refusalCode)
    expect(run.stderr()).toMatch(/refus/iu)
    expect(run.stderr(), 'the reason must not carry folder names').not.toContain(layout.workspace)
    expect(await healthy(port)).toBe(false)
  }, 60_000)

  it('leaves the signing state of the running broker alone when it refuses', async () => {
    const layout = installedLayout('state', true)
    const port = await freePort()
    // What a broker removes on its own start: a write that was cut off long ago.
    const queue = join(layout.workspace, 'signing-queue')
    const leftover = join(queue, '.11111111-1111-4111-8111-111111111111.4242.0123456789abcdef.tmp')
    mkdirSync(queue)
    writeFileSync(leftover, '{}')
    utimesSync(leftover, new Date(Date.now() - 86_400_000), new Date(Date.now() - 86_400_000))
    const run = startFromTestProcess(layout, entry, port)
    expect(await Promise.race([run.exited, sleep(30_000).then(() => 'timeout' as const)]), run.stderr()).toBe(refusalCode)
    expect(existsSync(leftover), 'a refused broker opened and cleaned the signing state').toBe(true)
  }, 60_000)

  it('is not unlocked by environment variables', async () => {
    const layout = installedLayout('env', true)
    const port = await freePort()
    const elsewhere = join(layout.workspace, 'elsewhere')
    mkdirSync(elsewhere)
    const run = startFromTestProcess(layout, entry, port, {
      KV_BROKER_ALLOW_ANY_PARENT: '1', KV_BROKER_SKIP_PARENT_CHECK: '1', KV_BROKER_PARENT_CHECK: '0',
      KV_BROKER_RELEASE_PATH: elsewhere, KV_BROKER_PACKAGE_ID: 'a'.repeat(64),
    })
    const code = await Promise.race([run.exited, sleep(30_000).then(() => 'timeout' as const)])
    expect(code, run.stderr()).toBe(refusalCode)
    expect(await healthy(port)).toBe(false)
  }, 60_000)

  it('refuses when its parent is a key-vault-desktop.exe from another folder', async () => {
    const layout = installedLayout('stranger', true)
    const stranger = join(layout.workspace, 'elsewhere', 'key-vault-desktop.exe')
    putExecutable(stranger)
    const port = await freePort()
    const run = await startFromDesktop(layout, entry, port, { desktop: stranger })
    const code = await Promise.race([run.exited, sleep(30_000).then(() => 'timeout' as const)])
    expect(code, run.stderr()).toBe(0) // the parent script only leaves once its child has gone
    expect(run.stderr()).toMatch(/refus/iu)
    expect(await healthy(port)).toBe(false)
  }, 60_000)

  it('refuses when the real desktop that started it is already gone', async () => {
    const layout = installedLayout('orphan', true)
    const port = await freePort()
    const log = join(layout.workspace, 'orphan.log')
    writeFileSync(log, '')
    const run = await startFromDesktop(layout, entry, port, { mode: 'leave', log })
    const child = await run.childPid
    const started = Date.now()
    while (Date.now() - started < 30_000 && alive(child)) await sleep(200)
    expect(alive(child), `still running: ${readFileSync(log, 'utf8')}`).toBe(false)
    expect(readFileSync(log, 'utf8')).toMatch(/refus/iu)
    expect(await healthy(port)).toBe(false)
  }, 60_000)

  it('starts as before when there is no key-vault-desktop.exe beside it', async () => {
    const layout = installedLayout('portable', false)
    expect(existsSync(join(layout.root, 'key-vault-desktop.exe'))).toBe(false)
    const port = await freePort()
    const run = startFromTestProcess(layout, entry, port)
    expect(await waitHealthy(port), `did not come up: ${run.stderr()}`).toBe(true)
  }, 60_000)
})
