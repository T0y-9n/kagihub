#!/usr/bin/env node
import { pathToFileURL } from 'node:url'
import { loadConfig } from './config.js'
import type { BrokerOperations } from './mcp-server.js'
import { RemoteBrokerOperations } from './remote-operations.js'
import { requestLoginBodySchema } from './schemas.js'
import { credentialUseCliResult } from './fill-host.js'
import { BrokerError } from './store.js'
import type { LoginTarget } from './mcp-server.js'
import { explainFailure } from './failure-explanation.js'
import { describeConfigFailure, describeFailure } from './failure-line.js'

const OPAQUE_ID = /^[A-Za-z0-9_-]{43}$/u

class CliError extends Error {
  constructor(public readonly code: string) {
    super(code)
    this.name = 'CliError'
  }
}

export interface CliIo {
  stdout(value: string): void
  stderr(value: string): void
}

function parseLogin(args: string[]): { targetUrl: string; entryPath: string | null; target: LoginTarget } {
  let targetUrl: string | undefined
  let entryPath: string | undefined
  let target: LoginTarget = 'chrome_extension'
  for (let index = 0; index < args.length; index += 1) {
    const flag = args[index]
    const value = args[index + 1]
    if ((flag !== '--url' && flag !== '--entry-path' && flag !== '--target') || value === undefined || value.startsWith('--')) {
      throw new CliError('INVALID_ARGUMENTS')
    }
    if (flag === '--url') {
      if (targetUrl !== undefined) throw new CliError('INVALID_ARGUMENTS')
      targetUrl = value
    } else if (flag === '--entry-path') {
      if (entryPath !== undefined) throw new CliError('INVALID_ARGUMENTS')
      entryPath = value
    } else {
      if (value !== 'desktop-browser' && value !== 'chrome-extension') throw new CliError('INVALID_ARGUMENTS')
      target = value === 'desktop-browser' ? 'desktop_browser' : 'chrome_extension'
    }
    index += 1
  }
  const parsed = requestLoginBodySchema.safeParse({
    ...(targetUrl === undefined ? {} : { targetUrl }),
    ...(entryPath === undefined ? {} : { entryPath }),
  })
  if (!parsed.success) throw new CliError('INVALID_ARGUMENTS')
  return { targetUrl: parsed.data.targetUrl, entryPath: parsed.data.entryPath ?? null, target }
}

const UUID_V4 = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/iu

function parseCredentialUse(args: string[]): { entryRef: string; operationKey: string } {
  let entryRef: string | undefined
  let operationKey: string | undefined
  let target: string | undefined
  for (let index = 0; index < args.length; index += 1) {
    const flag = args[index]
    const value = args[index + 1]
    if ((flag !== '--entry-ref' && flag !== '--target' && flag !== '--operation-key') || value === undefined || value.startsWith('--')) {
      throw new CliError('INVALID_ARGUMENTS')
    }
    if (flag === '--entry-ref') entryRef = value
    if (flag === '--target') target = value
    if (flag === '--operation-key') operationKey = value
    index += 1
  }
  if (!entryRef || !UUID_V4.test(entryRef) || target !== 'active-tab') throw new CliError('INVALID_ARGUMENTS')
  if (operationKey !== undefined && !UUID_V4.test(operationKey)) throw new CliError('INVALID_ARGUMENTS')
  return { entryRef, operationKey: operationKey ?? crypto.randomUUID() }
}

function parseCredentialInstall(args: string[]): { dest: string; entryHint: string | null; operationKey: string } {
  const values = new Map<string, string>()
  for (let index = 0; index < args.length; index += 2) {
    const flag = args[index]
    const value = args[index + 1]
    if (!flag || !['--dest', '--entry-hint', '--operation-key'].includes(flag) || !value || value.startsWith('--') || values.has(flag)) throw new CliError('INVALID_ARGUMENTS')
    values.set(flag, value)
  }
  const dest = values.get('--dest')
  const operationKey = values.get('--operation-key') ?? crypto.randomUUID()
  if (!dest || !UUID_V4.test(operationKey)) throw new CliError('INVALID_ARGUMENTS')
  return { dest, entryHint: values.get('--entry-hint') ?? null, operationKey }
}

export async function runCli(args: string[], operations: BrokerOperations, io: CliIo): Promise<number> {
  try {
    const command = args[0]
    if (command === 'credential' && args[1] === 'install') {
      const input = parseCredentialInstall(args.slice(2))
      if (!operations.requestInstall) throw new BrokerError('BROKER_UNAVAILABLE')
      io.stdout(`${JSON.stringify(await operations.requestInstall(input.dest, input.entryHint, input.operationKey))}\n`)
      return 0
    }
    if (command === 'credential' && args[1] === 'use') {
      const input = parseCredentialUse(args.slice(2))
      const started = new Date().toISOString()
      const result = await operations.requestCredentialUse(input.entryRef, input.operationKey)
      const resultCode = result.status === 'FILLED' ? 'OK' : result.status === 'EXPIRED' ? 'EXPIRED' : result.status === 'FAILED' ? 'HOST_UNAVAILABLE' : null
      if (resultCode) io.stdout(credentialUseCliResult(resultCode, input.operationKey, started, new Date().toISOString()))
      else io.stdout(`${JSON.stringify({ operation_id: input.operationKey, applied: false, result_code: null, started_at: started, completed_at: null, request_handle: result.requestHandle, status: result.status })}\n`)
      return result.status === 'FAILED' || result.status === 'EXPIRED' ? 1 : 0
    }
    if (command === 'login') {
      const input = parseLogin(args.slice(1))
      io.stdout(`${JSON.stringify(await operations.requestLogin(input.targetUrl, input.entryPath, input.target))}\n`)
      return 0
    }
    if (command === 'status' && args.length === 2 && OPAQUE_ID.test(args[1]!)) {
      io.stdout(`${JSON.stringify(await operations.requestStatus(args[1]!))}\n`)
      return 0
    }
    throw new CliError('INVALID_ARGUMENTS')
  } catch (error) {
    const code = error instanceof CliError || error instanceof BrokerError ? error.code : 'INTERNAL_ERROR'
    // Tools read the first line; the lines after it are for a person.
    io.stderr(`${JSON.stringify({ error: code })}\n`)
    io.stderr(`${explainFailure(code)}${code === 'INTERNAL_ERROR' ? `${describeFailure(error)}\n` : ''}`)
    return error instanceof CliError ? 2 : 1
  }
}

async function main(): Promise<void> {
  let operations: BrokerOperations
  try {
    operations = new RemoteBrokerOperations(loadConfig())
  } catch (error) {
    process.stderr.write(`${JSON.stringify({ error: 'INVALID_CONFIGURATION' })}\n${explainFailure('INVALID_CONFIGURATION')}${describeConfigFailure(error)}\n`)
    process.exitCode = 1
    return
  }
  process.exitCode = await runCli(process.argv.slice(2), operations, {
    stdout: (value) => process.stdout.write(value),
    stderr: (value) => process.stderr.write(value),
  })
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) void main()
