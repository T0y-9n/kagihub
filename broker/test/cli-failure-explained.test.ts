import { execFile } from 'node:child_process'
import { randomBytes } from 'node:crypto'
import { createServer } from 'node:net'
import { fileURLToPath } from 'node:url'
import { describe, expect, it } from 'vitest'

const cliPath = fileURLToPath(new URL('../src/cli.ts', import.meta.url))
const token = randomBytes(32).toString('base64url')

function run(args: string[], env: Record<string, string>): Promise<{ code: number; stdout: string; lines: string[] }> {
  return new Promise((resolve) => {
    execFile(process.execPath, ['--import', 'tsx', cliPath, ...args],
      { windowsHide: true, env: { ...process.env, KV_BROKER_TOKEN: token, ...env } },
      (error, stdout, stderr) => resolve({ code: error ? Number(error.code) : 0, stdout, lines: stderr.trimEnd().split('\n') }))
  })
}

/** A port nothing listens on. */
async function closedPort(): Promise<string> {
  const probe = createServer()
  const port = await new Promise<number>((resolve) => probe.listen(0, '127.0.0.1', () => resolve((probe.address() as { port: number }).port)))
  await new Promise((resolve) => probe.close(resolve))
  return String(port)
}

describe('the broker command line explains a failure after its JSON line', () => {
  it('names the setting that is wrong, and never its value', async () => {
    const wrongPort = await run(['login', '--url', 'https://example.com'], { KV_BROKER_PORT: '70000' })
    expect(wrongPort.code).toBe(1)
    expect(wrongPort.lines[0]).toBe('{"error":"INVALID_CONFIGURATION"}')
    expect(wrongPort.lines.slice(1).join('\n')).toContain('KV_BROKER_PORT must be an integer from 1 to 65535')
    expect(wrongPort.lines.join('\n')).toContain('設定')
    const badToken = 'not-a-real-token'
    const wrongToken = await run(['login', '--url', 'https://example.com'], { KV_BROKER_TOKEN: badToken })
    expect(wrongToken.lines[0]).toBe('{"error":"INVALID_CONFIGURATION"}')
    expect(wrongToken.lines.join('\n')).toContain('KV_BROKER_TOKEN must be')
    expect(wrongToken.lines.join('\n')).not.toContain(badToken)
  }, 30_000)

  it('explains wrong arguments and a broker that is not running in English and Japanese', async () => {
    const port = await closedPort()
    const wrongArguments = await run(['login'], { KV_BROKER_PORT: port })
    expect(wrongArguments.code).toBe(2)
    expect(wrongArguments.lines[0]).toBe('{"error":"INVALID_ARGUMENTS"}')
    expect(wrongArguments.lines).toHaveLength(3)
    const unreachable = await run(['login', '--url', 'https://example.com'], { KV_BROKER_PORT: port })
    expect(unreachable.code).toBe(1)
    expect(unreachable.stdout).toBe('')
    expect(unreachable.lines[0]).toBe('{"error":"BROKER_UNREACHABLE"}')
    expect(unreachable.lines[1]).toMatch(/^KagiHub is not answering/u)
    expect(unreachable.lines[2]).toContain('鍵ハブ')
  }, 30_000)
})
