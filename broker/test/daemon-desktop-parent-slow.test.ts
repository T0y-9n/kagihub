// A busy PC needed up to 8 s just to start PowerShell and 18.7 s for a whole broker start (2026-12-01/02). "Windows
// did not answer yet" is not "another program started me": the broker asks again while the desktop still waits (90 s).
// Where the helper cannot run at all (Add-Type is forbidden), one Get-Process names the parent instead.
// Real processes as in daemon-desktop-parent.test.ts. These mostly wait, so they run side by side.
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { afterAll, beforeAll, describe, it } from 'vitest'
import {
  cleanUp, forbidAddType, freePort, healthy, installedLayout, prefixHelperScript, refusalCode, sleep, startFromDesktop, startFromTestProcess, waitHealthy,
} from './desktop-parent-harness.js'

// Made one after another before anything is timed: each copies about 180 MB, which would hold up the others.
const labels = ['slow', 'hung', 'noaddtype-鍵の箱', 'noaddtypeother', 'slowother', 'never'] as const
const layouts = new Map<string, ReturnType<typeof installedLayout>>()
function prepared(label: (typeof labels)[number]): ReturnType<typeof installedLayout> {
  const layout = layouts.get(label)
  if (!layout) throw new Error(`no layout was prepared for ${label}`)
  return layout
}

beforeAll(() => {
  if (process.platform === 'win32') for (const label of labels) layouts.set(label, installedLayout(label, true))
}, 300_000)
afterAll(cleanUp, 120_000)

describe.runIf(process.platform === 'win32').concurrent('installed daemon.js on a PC where the helper is slow or broken', () => {
  it('opens for its desktop when PowerShell needs 9 s to get ready', async ({ expect }) => {
    const layout = prepared('slow')
    prefixHelperScript(layout, 'Start-Sleep -Seconds 9')
    const port = await freePort()
    const run = await startFromDesktop(layout, 'daemon.js', port)
    expect(await waitHealthy(port, 60_000), `did not come up: ${run.stderr()}`).toBe(true)
  }, 90_000)

  it('opens for its desktop when the first helper hung and was replaced', async ({ expect }) => {
    const layout = prepared('hung')
    const starts = join(layout.workspace, 'helper-starts.txt').replaceAll('\\', '/')
    prefixHelperScript(layout, `[IO.File]::AppendAllText('${starts}', 'x'); if ((Get-Item -LiteralPath '${starts}').Length -le 1) { Start-Sleep -Seconds 600 }`)
    const port = await freePort()
    const run = await startFromDesktop(layout, 'daemon.js', port)
    expect(await waitHealthy(port, 60_000), `did not come up: ${run.stderr()}`).toBe(true)
    expect(readFileSync(starts, 'utf8').length).toBeGreaterThanOrEqual(2)
  }, 90_000)

  it('opens for its desktop when Windows forbids Add-Type', async ({ expect }) => {
    // The folder name checks that the answer survives the console code page.
    const layout = prepared('noaddtype-鍵の箱')
    forbidAddType(layout)
    const port = await freePort()
    const run = await startFromDesktop(layout, 'daemon.js', port)
    expect(await waitHealthy(port, 60_000), `did not come up: ${run.stderr()}`).toBe(true)
  }, 90_000)

  it('refuses another parent when Windows forbids Add-Type, without waiting for the whole patience', async ({ expect }) => {
    const layout = prepared('noaddtypeother')
    forbidAddType(layout)
    const port = await freePort()
    const started = Date.now()
    const run = startFromTestProcess(layout, 'daemon.js', port)
    expect(await Promise.race([run.exited, sleep(80_000).then(() => 'timeout' as const)]), run.stderr()).toBe(refusalCode)
    expect(run.stderr()).toMatch(/another program/u)
    expect(Date.now() - started).toBeLessThan(50_000)
    expect(await healthy(port)).toBe(false)
  }, 90_000)

  it('still refuses another parent after waiting for a slow helper', async ({ expect }) => {
    const layout = prepared('slowother')
    prefixHelperScript(layout, 'Start-Sleep -Seconds 9')
    const port = await freePort()
    const run = startFromTestProcess(layout, 'daemon.js', port)
    expect(await Promise.race([run.exited, sleep(60_000).then(() => 'timeout' as const)]), run.stderr()).toBe(refusalCode)
    expect(run.stderr()).toMatch(/another program/u)
    expect(await healthy(port)).toBe(false)
  }, 90_000)

  it('refuses, inside the 90 s the desktop waits, when the helper never answers', async ({ expect }) => {
    const layout = prepared('never')
    prefixHelperScript(layout, 'Start-Sleep -Seconds 600')
    const port = await freePort()
    const started = Date.now()
    const run = startFromTestProcess(layout, 'daemon.js', port)
    expect(await Promise.race([run.exited, sleep(100_000).then(() => 'timeout' as const)]), run.stderr()).toBe(refusalCode)
    expect(Date.now() - started).toBeLessThan(80_000)
    expect(run.stderr()).toMatch(/did not answer/u)
    expect(await healthy(port)).toBe(false)
  }, 120_000)
})
