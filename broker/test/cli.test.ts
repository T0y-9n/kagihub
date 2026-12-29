import { describe, expect, it, vi } from 'vitest'
import { runCli } from '../src/cli.js'
import type { BrokerOperations } from '../src/mcp-server.js'
import { execFile } from 'node:child_process'
import { randomBytes, randomUUID } from 'node:crypto'
import { fileURLToPath } from 'node:url'
import { promisify } from 'node:util'
import { startBroker } from './handoff-harness.js'

const cliPath = fileURLToPath(new URL('../src/cli.ts', import.meta.url))

it('requests installation through a real CLI and broker', async () => {
  const token = randomBytes(32).toString('base64url')
  const broker = await startBroker(token, `chrome-extension://${'e'.repeat(32)}`)
  try {
    const operationKey = randomUUID()
    const execute = (args: string[]) => promisify(execFile)(process.execPath, ['--import', 'tsx', cliPath, ...args], {
      cwd: process.cwd(), env: { ...process.env, KV_BROKER_PORT: String(broker.port), KV_BROKER_TOKEN: token },
    })
    const install = (dest: string) => ['credential', 'install', '--dest', dest, '--operation-key', operationKey]
    const first = JSON.parse((await execute(install('user@host:/a'))).stdout) as { requestHandle: string }
    const second = JSON.parse((await execute(install('user@host:/a'))).stdout) as { requestHandle: string }
    expect(first.requestHandle).toMatch(/^[A-Za-z0-9_-]{43}$/u)
    expect(second.requestHandle).toBe(first.requestHandle)
    expect(JSON.parse((await execute(['status', first.requestHandle])).stdout)).toEqual(first)
    await expect(execute(install('user@host:/b'))).rejects.toMatchObject({ stderr: expect.stringContaining('CONFLICT') })
  } finally { await broker.close() }
}, 20_000)

const handle = 'a'.repeat(43)

function harness() {
  const operations: BrokerOperations = {
    candidatesForActiveTab: vi.fn(() => []),
    requestFill: vi.fn(),
    requestLogin: vi.fn(() => ({ requestHandle: handle, status: 'PENDING_EXECUTION', expiresAt: 1234 })),
    requestCredentialUse: vi.fn(() => ({ requestHandle: handle, status: 'PENDING_EXECUTION', expiresAt: 1234 })),
    requestStatus: vi.fn(() => ({ requestHandle: handle, status: 'PENDING_EXECUTION', expiresAt: 1234 })),
  }
  const stdout = vi.fn<(value: string) => void>()
  const stderr = vi.fn<(value: string) => void>()
  return { operations, stdout, stderr }
}

describe('key-vault CLI', () => {
  it('uses the same BrokerOperations requestLogin operation as MCP', async () => {
    const { operations, stdout, stderr } = harness()
    expect(await runCli([
      'login', '--url', 'https://EXAMPLE.com:443/login', '--entry-path', '仕事/Example',
    ], operations, { stdout, stderr })).toBe(0)
    expect(operations.requestLogin).toHaveBeenCalledWith('https://example.com/login', '仕事/Example', 'chrome_extension')
    expect(stdout).toHaveBeenCalledWith(`${JSON.stringify({ requestHandle: handle, status: 'PENDING_EXECUTION', expiresAt: 1234 })}\n`)
    expect(stderr).not.toHaveBeenCalled()
  })

  it('keeps the Chrome extension login path available by explicit target', async () => {
    const { operations, stdout, stderr } = harness()
    expect(await runCli([
      'login', '--url', 'https://example.com/login', '--target', 'chrome-extension',
    ], operations, { stdout, stderr })).toBe(0)
    expect(operations.requestLogin).toHaveBeenCalledWith('https://example.com/login', null, 'chrome_extension')
    expect(stderr).not.toHaveBeenCalled()
  })

  it('uses the same BrokerOperations requestStatus operation', async () => {
    const { operations, stdout, stderr } = harness()
    expect(await runCli(['status', handle], operations, { stdout, stderr })).toBe(0)
    expect(operations.requestStatus).toHaveBeenCalledWith(handle)
    expect(stdout).toHaveBeenCalledOnce()
    expect(stderr).not.toHaveBeenCalled()
  })

  it('rejects invalid or secret-bearing URL forms before calling the broker', async () => {
    for (const targetUrl of ['http://example.com/login', 'https://user:pass@example.com/login']) {
      const { operations, stdout, stderr } = harness()
      expect(await runCli(['login', '--url', targetUrl], operations, { stdout, stderr })).toBe(2)
      expect(operations.requestLogin).not.toHaveBeenCalled()
      expect(stdout).not.toHaveBeenCalled()
      expect(stderr).toHaveBeenCalledWith(`${JSON.stringify({ error: 'INVALID_ARGUMENTS' })}\n`)
    }
  })

  it('prints credential.use result codes without secret fields', async () => {
    const { operations, stdout, stderr } = harness()
    const code = await runCli([
      'credential', 'use', '--entry-ref', 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa', '--target', 'active-tab',
    ], operations, { stdout, stderr })
    expect(code).toBe(0)
    expect(operations.requestLogin).not.toHaveBeenCalled()
    const printed = JSON.parse(String(stdout.mock.calls[0]?.[0]).trim()) as Record<string, unknown>
    expect(printed.result_code).toBeNull()
    expect(operations.requestCredentialUse).toHaveBeenCalledOnce()
    expect(printed).not.toHaveProperty('password')
    expect(printed).not.toHaveProperty('username')
    expect(stderr).not.toHaveBeenCalled()
  })
})
