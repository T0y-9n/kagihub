import { createServer, type Server } from 'node:http'
import type { AddressInfo } from 'node:net'
import { afterEach, describe, expect, it } from 'vitest'
import { requestSignal } from './requestTimeout'
import { HttpDevicePairingClient, HttpEncryptedSyncTransport } from './syncClient'
import { classifyVaultSyncError } from './vaultSync'

const servers: Server[] = []

afterEach(async () => {
  for (const server of servers.splice(0)) {
    server.closeAllConnections()
    await new Promise<void>((resolve) => server.close(() => resolve()))
  }
})

/** Accepts the request and never finishes the answer, like a proxy whose backend hangs. */
async function silentServer(sendHeaders: boolean): Promise<string> {
  const server = createServer((_request, response) => {
    if (!sendHeaders) return
    response.writeHead(200, { 'Content-Type': 'application/json' })
    response.write('{')
  })
  servers.push(server)
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve))
  return `http://127.0.0.1:${(server.address() as AddressInfo).port}`
}

describe('sync requests to a server that never answers', () => {
  it('gives up instead of waiting forever', async () => {
    const transport = new HttpEncryptedSyncTransport(await silentServer(false), 150)
    await expect(transport.head('space', 'token')).rejects.toMatchObject({ name: 'TimeoutError' })
    await expect(transport.pull('space', 'token')).rejects.toMatchObject({ name: 'TimeoutError' })
  })

  it('also gives up when the body stops halfway', async () => {
    const transport = new HttpEncryptedSyncTransport(await silentServer(true), 150)
    await expect(transport.pull('space', 'token')).rejects.toMatchObject({ name: 'TimeoutError' })
  })

  it('gives up on a pairing request', async () => {
    const client = new HttpDevicePairingClient(await silentServer(false), 150)
    await expect(client.status('pairing', 'token')).rejects.toMatchObject({ name: 'TimeoutError' })
  })

  it('still ends early when the caller cancels', async () => {
    const caller = new AbortController()
    const signal = requestSignal(caller.signal, 60_000)
    caller.abort(new Error('locked'))
    expect(signal.aborted).toBe(true)
    expect(signal.reason).toEqual(new Error('locked'))
  })

  it('tells the person that the server could not be reached', async () => {
    const transport = new HttpEncryptedSyncTransport(await silentServer(false), 150)
    const error = await transport.head('space', 'token').catch((reason: unknown) => reason)
    expect(classifyVaultSyncError(error, true)).toEqual({ state: 'error', label: '同期サーバーへ接続できません' })
  })
})
