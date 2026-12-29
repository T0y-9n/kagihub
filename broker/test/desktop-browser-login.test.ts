import { connect, createServer, type AddressInfo, type Socket } from 'node:net'
import { describe, expect, it, vi } from 'vitest'
import type { BrokerConfig } from '../src/config.js'
import { DesktopBrowserLoginCoordinator } from '../src/desktop-browser-login.js'
import { liveDeps } from '../src/fill-host.js'
import { sealDelivery, verifyReceipt } from '../src/protected-delivery.js'
import { startBroker } from './handoff-harness.js'

const handoffId = 'h'.repeat(43)
const config: BrokerConfig = { port: 7341, token: Buffer.alloc(32, 1) }

function protectedRequest(registration: Record<string, unknown>, handoff: Record<string, unknown>, timestamp: number) {
  const binding = { appId: 'code-rei-desktop-browser', handoffId, requestId: String(handoff.requestId) }
  const key = Buffer.from(String(registration.deliverKeyB64), 'base64url')
  const plaintext = JSON.stringify({ ...binding, credential: { username: 'private-user', password: 'private-password' } })
  const envelope = sealDelivery(key, binding, Buffer.from(plaintext), timestamp)
  const send = (body: string) => fetch(String(registration.deliverUrl), {
    method: 'POST',
    headers: { 'content-type': 'application/json', 'x-kv-app': binding.appId, 'x-kv-handoff': handoffId, 'x-kv-request': binding.requestId, 'x-kv-delivery-protocol': '2' },
    body,
  })
  return { binding, key, envelope, plaintext, send }
}

describe('desktop browser login coordinator', () => {
  it('waits for a real delayed registration response using its default broker wiring', async () => {
    const broker = await startBroker(Buffer.alloc(32, 2).toString('base64url'), `chrome-extension://${'e'.repeat(32)}`)
    const sockets = new Set<Socket>()
    const timers = new Set<NodeJS.Timeout>()
    let registrationSeen = false
    const proxy = createServer((client) => {
      const upstream = connect(broker.port, '127.0.0.1')
      sockets.add(client); sockets.add(upstream)
      client.on('close', () => { sockets.delete(client); upstream.destroy() })
      upstream.on('close', () => { sockets.delete(upstream); client.destroy() })
      client.on('error', () => upstream.destroy())
      upstream.on('error', () => client.destroy())
      let requestPrefix = ''
      let delayResponse = false
      client.on('data', (chunk: Buffer) => {
        requestPrefix = (requestPrefix + chunk.toString('latin1')).slice(-4096)
        if (requestPrefix.includes('POST /v1/apps/register HTTP/1.1\r\n')) { registrationSeen = true; delayResponse = true }
        upstream.write(chunk)
      })
      upstream.on('data', (chunk: Buffer) => {
        if (!delayResponse) { client.write(chunk); return }
        const timer = setTimeout(() => { timers.delete(timer); if (!client.destroyed) client.write(chunk) }, 3200)
        timers.add(timer)
      })
    })
    await new Promise<void>((resolve) => proxy.listen(0, '127.0.0.1', resolve))
    const address = proxy.address() as AddressInfo
    broker.config.port = address.port
    const coordinator = new DesktopBrowserLoginCoordinator({ ...broker.config })
    const realCoordinator = coordinator as unknown as { ensureReceiver(): Promise<void>; register(now: number): Promise<void> }
    try {
      await realCoordinator.ensureReceiver()
      await expect(realCoordinator.register(Date.now())).resolves.toBeUndefined()
      expect(registrationSeen).toBe(true)
    } finally {
      await coordinator.close()
      for (const timer of timers) clearTimeout(timer)
      for (const socket of sockets) socket.destroy()
      await new Promise<void>((resolve) => proxy.close(() => resolve()))
      await broker.close()
    }
  }, 15_000)

  it('refuses before asking for approval, because the receiving window cannot be checked', async () => {
    const coordinator = new DesktopBrowserLoginCoordinator({ ...config, port: 1 })
    try {
      await expect(coordinator.requestLogin('https://example.test/login', null)).rejects.toThrow('DESKTOP_LOGIN_UNAVAILABLE')
      await expect(liveDeps().inject('value')).rejects.toThrow('HOST_UNAVAILABLE')
    } finally { await coordinator.close() }
  })

  it('accepts one signed delivery and injects username then password without returning either', async () => {
    let register: Record<string, unknown> | null = null
    let handoff: Record<string, unknown> | null = null
    const inject = vi.fn(async () => undefined)
    const coordinator = new DesktopBrowserLoginCoordinator(config, {
      now: () => 1_000,
      foregroundWindow: async () => '123',
      inject,
      brokerCall: async (path, _method, bodyText) => {
        if (path === '/v1/apps/register') {
          register = JSON.parse(bodyText) as Record<string, unknown>
          return { status: 200, ok: true, bodyText: '{}' }
        }
        handoff = JSON.parse(bodyText) as Record<string, unknown>
        return { status: 202, ok: true, bodyText: JSON.stringify({ handoffId }) }
      },
    })

    const started = await coordinator.requestLogin('https://portal.example.jp/login', '合同会社青空')
    expect(started).toMatchObject({ requestHandle: handoffId, status: 'PENDING_LOCAL_APPROVAL' })
    try {
      expect(register).toMatchObject({ deliveryProtocol: 2 })
      const { binding, key, envelope, plaintext, send } = protectedRequest(register!, handoff!, 1_000)
      expect((await send(plaintext)).status).toBe(403)
      const response = await send(JSON.stringify(envelope))
      expect(response.status).toBe(200)
      const receipt = await response.json()
      expect(verifyReceipt(key, binding, envelope, receipt)).toBe(true)
      expect(inject).toHaveBeenCalledWith('private-user', 'private-password')
      expect(coordinator.requestStatus(handoffId)).toMatchObject({ status: 'FILLED' })
      const replay = await send(JSON.stringify(envelope))
      expect(replay.status).toBe(200)
      expect(await replay.json()).toEqual(receipt)
      expect(inject).toHaveBeenCalledTimes(1)
      const different = sealDelivery(key, binding, Buffer.from(plaintext), 1_000)
      expect((await send(JSON.stringify(different))).status).toBe(409)
    } finally { await coordinator.close() }
  })

  it('rejects a delivery when the foreground desktop window changed', async () => {
    let register: Record<string, unknown> | null = null
    let handoff: Record<string, unknown> | null = null
    let foreground = '123'
    const inject = vi.fn(async () => undefined)
    const coordinator = new DesktopBrowserLoginCoordinator(config, {
      now: () => 2_000,
      foregroundWindow: async () => foreground,
      inject,
      brokerCall: async (path, _method, bodyText) => {
        if (path === '/v1/apps/register') { register = JSON.parse(bodyText) as Record<string, unknown>; return { status: 200, ok: true, bodyText: '{}' } }
        handoff = JSON.parse(bodyText) as Record<string, unknown>
        return { status: 202, ok: true, bodyText: JSON.stringify({ handoffId }) }
      },
    })
    await coordinator.requestLogin('https://portal.example.jp/login', null)
    foreground = '999'
    try {
      const { envelope, send } = protectedRequest(register!, handoff!, 2_000)
      const response = await send(JSON.stringify(envelope))
      expect(response.status).toBe(409)
      expect(inject).not.toHaveBeenCalled()
      expect(coordinator.requestStatus(handoffId)).toMatchObject({ status: 'FAILED' })
    } finally { await coordinator.close() }
  })
})
