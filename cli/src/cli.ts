import { randomBytes, randomUUID } from 'node:crypto'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'

import { authenticatedBrokerCall, noAnswerCode } from '../../broker/src/challenge-client.js'
import { decodeBrokerToken } from '../../broker/src/config.js'
import { explainFailure } from '../../broker/src/failure-explanation.js'
import { describeFailure } from '../../broker/src/failure-line.js'
import { openDelivery, protectedDeliveryBinding, signReceipt, type DeliveryReceipt, type ProtectedDelivery } from '../../broker/src/protected-delivery.js'
import packageJson from '../../package.json' with { type: 'json' }
import { forgetToken, loadSavedToken, saveToken } from './token-store.js'
import { ENV_PROBE_PATH, HTTPS_PROBE_PATH, SSH_PROBE_PATH, envProbeStatusSchema, sshProbeHandleSchema, sshProbeStatusSchema } from '../../broker/src/ssh-probe-contract.js'

// onWait gets a line to show at once, while kv still waits (the result itself is printed only at the end).
interface CliEnvironment { brokerPort?: number; brokerToken?: string; timeoutMs?: number; onWait?: (line: string) => void }
interface CliResult { stdout: string; stderr: string; exitCode: number }
const sessionTokens = new Map<number, string>()

function usage(): string {
  return 'Usage: kv <status|list|get> [name-or-id] [--field password|username|totp|notes] [--json]\n       kv <ssh-probe|https-probe|env-probe> [request-handle]\n       kv --version'
}

/** The kv code and its fixed detail, the usage, and the check of a connection key are texts of our own. */
const OWN_TEXT = /^(?:[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)*$|INVALID_BROKER_CHALLENGE: |Usage: kv |KV_BROKER_TOKEN must be )/u

/** What kv writes for a failure: the code first, since tools read it, then what it means. Any other error may quote a value. */
export function failureText(error: unknown): string {
  const message = error instanceof Error ? error.message : ''
  if (OWN_TEXT.test(message)) return `${message}\n${explainFailure(message)}`
  return `INTERNAL_ERROR\n${explainFailure('INTERNAL_ERROR')}${describeFailure(error)}\n`
}

export function cliExitCode(error: unknown): number {
  const message = error instanceof Error ? error.message : String(error)
  if (message === 'VAULT_LOCKED') return 2
  if (message === 'CREDENTIAL_NOT_FOUND' || message === 'FIELD_NOT_FOUND' || message === 'AMBIGUOUS_CREDENTIAL') return 3
  if (message === 'PERMISSION_DENIED' || message === 'APPROVAL_TIMEOUT') return 4
  if (message === 'BROKER_UNREACHABLE') return 5
  return 1
}

// The broker may need several seconds to look up who is calling on a busy machine.
const PLAIN_CALL_TIMEOUT_MS = 30_000
const HANDOFF_POLL_MS = 250

export function pairingWaitLine(locale: string, timeoutMs: number, code?: string): string {
  const seconds = Math.ceil(timeoutMs / 1000)
  const digits = code ? `${code.slice(0, 3)} ${code.slice(3)}` : ''
  if (/^ja\b/iu.test(locale)) {
    return `鍵ハブのデスクトップで「KagiHub CLI」の接続を許可してください（${seconds} 秒まで待ちます）\n${digits ? `番号 ${digits} が同じ時だけ許可してください\n` : ''}`
  }
  return `Allow the connection of "KagiHub CLI" in the KagiHub desktop app (waiting up to ${seconds} seconds)\n${digits ? `Allow it only if the number shown there is ${digits}\n` : ''}`
}

async function plainCall(port: number, path: string, method = 'GET', value?: unknown): Promise<Record<string, unknown>> {
  let response: Response
  try {
    const init: RequestInit = { method, cache: 'no-store', signal: AbortSignal.timeout(PLAIN_CALL_TIMEOUT_MS), headers: value === undefined ? {} : { 'content-type': 'application/json' } }
    if (value !== undefined) init.body = JSON.stringify(value)
    response = await fetch(`http://127.0.0.1:${port}${path}`, init)
  } catch (error) { throw new Error(noAnswerCode(error) ?? 'BROKER_UNREACHABLE') }
  const body = await response.json().catch((error: unknown) => {
    const noAnswer = noAnswerCode(error)
    if (noAnswer) throw new Error(noAnswer)
    return null
  }) as Record<string, unknown> | null
  if (!body || typeof body !== 'object') throw new Error(response.ok ? 'BROKER_REPLY_INVALID' : `BROKER_HTTP_${response.status}`)
  if (!response.ok) throw new Error(typeof body.error === 'string' ? body.error : `BROKER_HTTP_${response.status}`)
  return body
}

async function pair(port: number, timeoutMs: number, onWait?: (line: string) => void): Promise<string> {
  const requested = await plainCall(port, '/v1/apps/pair-request', 'POST', { appId: 'key-vault-cli', displayName: 'Key-Vault CLI', showsCode: true })
  const pairingId = String(requested.pairingId ?? '')
  // A person waits here up to the timeout; without this line the window looks stuck (12-06 07:2x).
  if (requested.state !== 'APPROVED') {
    onWait?.(pairingWaitLine(Intl.DateTimeFormat().resolvedOptions().locale, timeoutMs, typeof requested.code === 'string' ? requested.code : undefined))
  }
  const deadline = Date.now() + timeoutMs
  while (Date.now() < deadline) {
    const result = await plainCall(port, `/v1/apps/pair-request/${encodeURIComponent(pairingId)}`)
    if (result.state === 'APPROVED' && typeof result.token === 'string') return result.token
    if (result.state === 'DENIED') throw new Error('PERMISSION_DENIED')
    if (result.state === 'LOCKED') throw new Error('VAULT_LOCKED')
    await new Promise((resolve) => setTimeout(resolve, 100))
  }
  throw new Error('APPROVAL_TIMEOUT')
}

async function brokerCall(port: number, tokenText: string, path: string, method = 'GET', value?: unknown): Promise<Record<string, unknown>> {
  const result = await authenticatedBrokerCall(
    { port, token: decodeBrokerToken(tokenText) } as Parameters<typeof authenticatedBrokerCall>[0],
    path, method, value === undefined ? undefined : JSON.stringify(value), undefined, 'key-vault-cli',
  ).catch((error: unknown) => {
    const noAnswer = noAnswerCode(error)
    throw noAnswer ? new Error(noAnswer) : error
  })
  const body = result.bodyText ? JSON.parse(result.bodyText) as Record<string, unknown> : {}
  if (!result.ok) throw new Error(typeof body.error === 'string' ? body.error : `BROKER_HTTP_${result.status}`)
  return body
}

async function requestCredential(command: 'list' | 'get', query: string | undefined, field: string | undefined, port: number, tokenText: string, timeoutMs: number): Promise<string> {
  const deliverKey = randomBytes(32)
  const requestId = randomUUID()
  let handoffId: string | null = null
  let expiresAt = 0
  let received: DeliveryReceipt | null = null
  let resolveDelivery!: (result: { handoffId: string; value: string }) => void
  const delivered = new Promise<{ handoffId: string; value: string }>((resolve) => { resolveDelivery = resolve })
  let stopped = false
  const receiver = createServer((request, response) => {
    void (async () => {
      const binding = protectedDeliveryBinding(request.headers, 'key-vault-cli')
      if (request.method !== 'POST' || request.url !== '/v1/keyvault/deliver' || !binding
        || binding.requestId !== requestId || (handoffId !== null && binding.handoffId !== handoffId)) {
        response.writeHead(403).end(); return
      }
      const chunks: Buffer[] = []
      let size = 0
      for await (const chunk of request) {
        const bytes = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk)
        size += bytes.length
        if (size > 4 * 1024 * 1024) { response.writeHead(413).end(); return }
        chunks.push(bytes)
      }
      const envelope = JSON.parse(Buffer.concat(chunks, size).toString('utf8')) as ProtectedDelivery
      const cleartext = openDelivery(deliverKey, binding, envelope, Date.now(), expiresAt)
      if (!cleartext) { response.writeHead(403).end(); return }
      try {
        const receipt = signReceipt(deliverKey, binding, envelope)
        if (received) {
          if (received.proof !== receipt.proof) { response.writeHead(409).end(); return }
          response.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify(received))
          return
        }
        const body = JSON.parse(cleartext.toString('utf8')) as {
          requestId?: unknown; handoffId?: unknown; credential?: { username?: unknown; password?: unknown }
        }
        const credential = body.credential
        if (body.requestId !== requestId || body.handoffId !== binding.handoffId
          || !credential || typeof credential.username !== 'string' || typeof credential.password !== 'string') {
          response.writeHead(400).end(); return
        }
        received = receipt
        response.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify(receipt))
        resolveDelivery({ handoffId: binding.handoffId, value: command === 'list' ? credential.username : credential.password })
      } finally {
        cleartext.fill(0)
      }
    })().catch(() => { if (!response.headersSent) response.writeHead(400).end() })
  })
  await new Promise<void>((resolve, reject) => receiver.once('error', reject).listen(0, '127.0.0.1', resolve))
  try {
    const receiverPort = (receiver.address() as AddressInfo).port
    await brokerCall(port, tokenText, '/v1/apps/register', 'POST', {
      appId: 'key-vault-cli', displayName: 'Key-Vault CLI', deliverUrl: `http://127.0.0.1:${receiverPort}/v1/keyvault/deliver`,
      deliverKeyB64: deliverKey.toString('base64url'), deliveryProtocol: 2, expiresAt: Date.now() + timeoutMs,
    })
    expiresAt = Date.now() + timeoutMs
    const requested = await brokerCall(port, tokenText, '/v1/apps/key-vault-cli/handoff', 'POST', {
      requestId, purpose: command === 'list' ? 'vault_cli_list' : 'vault_cli_get',
      match: { email: '', hosts: [], profileHint: query ?? '*', ...(field ? { fieldHints: [field] } : {}) },
      expiresAt,
    })
    handoffId = String(requested.handoffId ?? '')
    const returnedHandoffId = handoffId
    const terminal = (async (): Promise<never> => {
      while (!stopped) {
        await new Promise((resolve) => setTimeout(resolve, HANDOFF_POLL_MS))
        if (stopped) return await new Promise<never>(() => {})
        const status = await brokerCall(port, tokenText, `/v1/apps/key-vault-cli/handoff/${encodeURIComponent(returnedHandoffId)}`)
        if (status.state === 'DENIED') throw new Error('PERMISSION_DENIED')
        if (status.state === 'FAILED') throw new Error(status.errorCode === 'LOCKED' ? 'VAULT_LOCKED' : String(status.errorCode ?? 'DELIVERY_FAILED'))
        if (status.state === 'EXPIRED') throw new Error('APPROVAL_TIMEOUT')
        if (status.state === 'PENDING_LOCAL_APPROVAL' && status.candidateCount === 0) throw new Error('CREDENTIAL_NOT_FOUND')
      }
      return await new Promise<never>(() => {})
    })()
    let timer: NodeJS.Timeout | undefined
    const timeout = new Promise<never>((_, reject) => { timer = setTimeout(() => reject(new Error('APPROVAL_TIMEOUT')), timeoutMs) })
    const result = await Promise.race([delivered, terminal, timeout]).finally(() => { stopped = true; clearTimeout(timer) })
    if (result.handoffId !== returnedHandoffId) throw new Error('DELIVERY_FAILED')
    return result.value
  } finally {
    stopped = true
    await new Promise<void>((resolve) => receiver.close(() => resolve()))
    deliverKey.fill(0)
  }
}

export async function runCli(args: string[], environment: CliEnvironment = {}): Promise<CliResult> {
  if (args.length === 1 && (args[0] === '--help' || args[0] === '-h')) return { stdout: `${usage()}\n`, stderr: '', exitCode: 0 }
  if (args.length === 1 && (args[0] === '--version' || args[0] === '-V')) return { stdout: `${packageJson.version}\n`, stderr: '', exitCode: 0 }
  const port = environment.brokerPort ?? Number(process.env.KV_BROKER_PORT ?? '7341')
  if (!Number.isInteger(port) || port < 1 || port > 65535) throw new Error('BROKER_PORT_INVALID')
  const timeoutMs = environment.timeoutMs ?? 120_000
  const json = args.includes('--json')
  const positional = args.filter((arg) => arg !== '--json')
  const command = positional[0]
  const fieldIndex = positional.indexOf('--field')
  const field = fieldIndex >= 0 ? positional[fieldIndex + 1] : 'password'
  const allowedFields = new Set(['password', 'username', 'totp', 'notes'])
  const probePath = command === 'ssh-probe' ? SSH_PROBE_PATH
    : command === 'https-probe' ? HTTPS_PROBE_PATH
    : command === 'env-probe' ? ENV_PROBE_PATH
    : null
  if (probePath && positional.length !== 1 &&
    (positional.length !== 2 || !sshProbeHandleSchema.safeParse(positional[1]).success)) throw new Error(usage())
  if (!probePath && !((command === 'status' || command === 'list') && positional.length === 1) &&
    !(command === 'get' && Boolean(positional[1]) && typeof field === 'string' && allowedFields.has(field) &&
      ((fieldIndex === -1 && positional.length === 2) || (fieldIndex === 2 && positional.length === 4)))) throw new Error(usage())
  const lockedAtPairing: CliResult = { stdout: json ? '{"status":"locked"}\n' : 'locked\n', stderr: '', exitCode: 0 }
  let warning = ''
  const operationKey = probePath && positional.length === 1 ? randomUUID() : undefined
  const pairFresh = async (): Promise<string | null> => {
    let token: string
    try { token = await pair(port, timeoutMs, environment.onWait) } catch (error) {
      if (command === 'status' && error instanceof Error && error.message === 'VAULT_LOCKED') return null
      throw error
    }
    sessionTokens.set(port, token)
    try { await saveToken(port, token) } catch { warning = 'KV_CLI_TOKEN_NOT_SAVED: the next kv will ask to pair again\n' }
    return token
  }
  const run = async (tokenText: string): Promise<CliResult> => {
    const result = probePath
      ? await requestProbe(port, tokenText, probePath, positional[1], operationKey)
      : await runCommand(command, positional[1], field, json, port, tokenText, timeoutMs)
    return { ...result, stderr: `${warning}${result.stderr}` }
  }
  if (environment.brokerToken) return await run(environment.brokerToken)
  const remembered = sessionTokens.get(port) ?? await loadSavedToken(port)
  if (!remembered) {
    const token = await pairFresh()
    return token === null ? lockedAtPairing : await run(token)
  }
  try { return await run(remembered) } catch (error) {
    // A saved token the broker no longer accepts (revoked, re-paired, or a different broker on this port):
    // drop it and pair once. A freshly paired token that fails is reported as is, never retried.
    if (!brokerRefusedToken(error)) throw error
    sessionTokens.delete(port)
    await forgetToken(port)
    const token = await pairFresh()
    return token === null ? lockedAtPairing : await run(token)
  }
}

async function requestProbe(port: number, token: string, probePath: typeof SSH_PROBE_PATH | typeof HTTPS_PROBE_PATH | typeof ENV_PROBE_PATH,
  handle: string | undefined, operationKey: string | undefined): Promise<CliResult> {
  const reply = handle
    ? await brokerCall(port, token, `${probePath}/${handle}`)
    : await brokerCall(port, token, probePath, 'POST', { operationKey })
  const schema = probePath === ENV_PROBE_PATH ? envProbeStatusSchema : sshProbeStatusSchema
  const parsed = schema.safeParse(reply)
  if (!parsed.success || (handle && parsed.data.requestHandle !== handle)) {
    throw new Error(probePath === ENV_PROBE_PATH ? 'ENV_REPLY_INVALID'
      : probePath === SSH_PROBE_PATH ? 'SSH_REPLY_INVALID' : 'HTTPS_REPLY_INVALID')
  }
  return { stdout: `${JSON.stringify(parsed.data)}\n`, stderr: '', exitCode: 0 }
}

const REFUSED_TOKEN_ERRORS = new Set(['BROKER_CHALLENGE_HTTP_401', 'BROKER_CHALLENGE_HTTP_403', 'BROKER_IDENTITY_MISMATCH',
  'UNAUTHORIZED', 'FORBIDDEN', 'BROKER_HTTP_401', 'BROKER_HTTP_403'])

function brokerRefusedToken(error: unknown): boolean {
  return error instanceof Error && REFUSED_TOKEN_ERRORS.has(error.message)
}

async function runCommand(command: string | undefined, query: string | undefined, field: string | undefined, json: boolean,
  port: number, tokenText: string, timeoutMs: number): Promise<CliResult> {
  if (command === 'status') {
    const result = await brokerCall(port, tokenText, '/v1/cli/status')
    const state = String(result.state)
    return { stdout: json ? `${JSON.stringify({ status: state })}\n` : `${state}\n`, stderr: '', exitCode: 0 }
  }
  if (command === 'list') {
    const session = await brokerCall(port, tokenText, '/v1/cli/status')
    if (session.state !== 'unlocked') throw new Error('VAULT_LOCKED')
    const output = await requestCredential('list', undefined, undefined, port, tokenText, timeoutMs)
    if (json) {
      const credentials = output ? output.split('\n').map((line) => {
        const [name = '', username = '', url = ''] = line.split('\t')
        return { name, username, url }
      }) : []
      return { stdout: `${JSON.stringify(credentials)}\n`, stderr: '', exitCode: 0 }
    }
    return { stdout: output ? `${output}\n` : '', stderr: '', exitCode: 0 }
  }
  if (command === 'get') {
    if (!query || !field) throw new Error(usage())
    const session = await brokerCall(port, tokenText, '/v1/cli/status')
    if (session.state !== 'unlocked') throw new Error('VAULT_LOCKED')
    const value = await requestCredential('get', query, field, port, tokenText, timeoutMs)
    return { stdout: json ? `${JSON.stringify({ value })}\n` : `${value}\n`, stderr: '', exitCode: 0 }
  }
  throw new Error(usage())
}
