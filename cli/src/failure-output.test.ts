import { execFile } from 'node:child_process'
import { mkdtemp, rm } from 'node:fs/promises'
import { createServer } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { afterEach, beforeEach, describe, expect, it } from 'vitest'
import packageJson from '../../package.json' with { type: 'json' }
import { failureText } from './cli.js'

const main = fileURLToPath(new URL('./main.ts', import.meta.url))
let stateDir = ''
beforeEach(async () => { stateDir = await mkdtemp(join(tmpdir(), 'kv-cli-failure-')) })
afterEach(async () => { await rm(stateDir, { recursive: true, force: true }) })

function kv(args: string[], port: number): Promise<{ code: number; stdout: string; stderr: string }> {
  return new Promise((resolve) => {
    execFile(process.execPath, ['--import', 'tsx', main, ...args],
      { windowsHide: true, env: { ...process.env, KV_CLI_STATE_DIR: stateDir, KV_BROKER_PORT: String(port) } },
      (error, stdout, stderr) => resolve({ code: error ? Number(error.code) : 0, stdout, stderr }))
  })
}

/** A port nothing listens on. */
async function closedPort(): Promise<number> {
  const probe = createServer()
  const port = await new Promise<number>((resolve) => probe.listen(0, '127.0.0.1', () => resolve((probe.address() as { port: number }).port)))
  await new Promise((resolve) => probe.close(resolve))
  return port
}

describe('kv output', () => {
  it('prints its version without asking the broker', async () => {
    for (const flag of ['--version', '-V']) {
      expect(await kv([flag], await closedPort())).toEqual({ code: 0, stdout: `${packageJson.version}\n`, stderr: '' })
    }
  }, 30_000)

  it('keeps the code on the first line and explains it in English and Japanese', async () => {
    const result = await kv(['status'], await closedPort())
    expect(result.code).toBe(5)
    const lines = result.stderr.split('\n')
    expect(lines[0]).toBe('BROKER_UNREACHABLE')
    expect(lines[1]).toMatch(/^KagiHub is not answering/u)
    expect(lines[2]).toMatch(/鍵ハブ/u)
    expect(lines.slice(3)).toEqual([''])
  }, 30_000)

  it('leaves out the text of an error that is not one of its own, since it can quote a value', () => {
    let error: unknown
    try { JSON.parse('swordfish-from-a-reply') } catch (caught) { error = caught }
    expect(String(error)).toContain('swordfish')
    const text = failureText(error)
    expect(text).toMatch(/^INTERNAL_ERROR\n/u)
    expect(text).toContain('SyntaxError at failure-output.test.ts:')
    expect(text).not.toMatch(/swordfish|[A-Z]:[\\/]/u)
  })
})
