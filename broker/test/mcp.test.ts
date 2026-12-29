import { Client } from '@modelcontextprotocol/sdk/client/index.js'
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js'
import { afterEach, describe, expect, it } from 'vitest'
import { createMcpServer } from '../src/mcp-server.js'
import { BrokerStore } from '../src/store.js'
import type { BrokerOperations } from '../src/mcp-server.js'
import { randomBytes, randomUUID } from 'node:crypto'
import { RemoteBrokerOperations } from '../src/remote-operations.js'
import { startBroker } from './handoff-harness.js'

it('requests installation through the real MCP server and broker', async () => {
  const broker = await startBroker(randomBytes(32).toString('base64url'), `chrome-extension://${'e'.repeat(32)}`)
  const operations = new RemoteBrokerOperations(broker.config)
  const server = createMcpServer(operations)
  const client = new Client({ name: 'broker-test', version: '1.0.0' })
  const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair()
  try {
    await server.connect(serverTransport)
    await client.connect(clientTransport)
    const operationKey = randomUUID()
    const first = await client.callTool({ name: 'credentials.install_to_server', arguments: { dest: 'user@host:/a', operationKey } })
    const second = await client.callTool({ name: 'credentials.install_to_server', arguments: { dest: 'user@host:/a', operationKey } })
    const conflict = await client.callTool({ name: 'credentials.install_to_server', arguments: { dest: 'user@host:/b', operationKey } })
    expect(first.structuredContent).toMatchObject({ requestHandle: expect.stringMatching(/^[A-Za-z0-9_-]{43}$/u) })
    expect(second.structuredContent).toEqual(first.structuredContent)
    expect(conflict.isError).toBe(true)
    expect(JSON.stringify(conflict)).toContain('CONFLICT')
  } finally { await client.close(); await server.close(); await operations.close(); await broker.close() }
})

describe('MCP credential boundary', () => {
  const closeCallbacks: Array<() => Promise<void>> = []
  afterEach(async () => {
    await Promise.all(closeCallbacks.splice(0).map((close) => close()))
  })

  async function connectedClient(store: BrokerStore): Promise<Client> {
    const server = createMcpServer(store)
    const client = new Client({ name: 'broker-test', version: '1.0.0' })
    const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair()
    await server.connect(serverTransport)
    await client.connect(clientTransport)
    closeCallbacks.push(async () => { await client.close(); await server.close() })
    return client
  }

  async function connectedOperations(operations: BrokerOperations): Promise<Client> {
    const server = createMcpServer(operations)
    const client = new Client({ name: 'broker-test', version: '1.0.0' })
    const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair()
    await server.connect(serverTransport)
    await client.connect(clientTransport)
    closeCallbacks.push(async () => { await client.close(); await server.close() })
    return client
  }

  it('preserves the three active-tab tools and adds the secretless browser-login operation', async () => {
    const client = await connectedClient(new BrokerStore())
    expect((await client.listTools()).tools.map((tool) => tool.name).sort()).toEqual([
      'credentials.candidates_for_active_tab',
      'credentials.install_to_server',
      'credentials.request_card_fill',
      'credentials.request_fill',
      'credentials.request_login',
      'credentials.request_status',
      'credentials.search_candidates',
      'credentials.use',
    ])
  })

  it('never returns the extension-local credential identifier', async () => {
    const store = new BrokerStore()
    store.createSession(
      { origin: 'https://example.com', tabId: 1, windowId: 1, documentId: 'doc' },
      [{ id: 'private-entry-identifier', origins: ['https://example.com'] }],
      Date.now() + 60_000,
    )
    const client = await connectedClient(store)
    const result = await client.callTool({ name: 'credentials.candidates_for_active_tab', arguments: {} })
    const serialized = JSON.stringify(result)
    expect(serialized).not.toContain('private-entry-identifier')
    expect(serialized).not.toMatch(/username|password|title|path|space|token/i)
    expect(serialized).toContain('candidate-1')
  })

  it('requests a card fill from MCP without disclosing the checkout expectations', async () => {
    const store = new BrokerStore()
    store.createSession({ origin: 'https://checkout-fixture.test', tabId: 1, windowId: 1, documentId: 'checkout' }, [], Date.now() + 60_000)
    const client = await connectedClient(store)
    const request = await client.callTool({
      name: 'credentials.request_card_fill', arguments: { merchant: 'Fixture shop', amount: '19.50', currency: 'USD' },
    })
    expect(request.isError).toBeFalsy()
    expect(request.structuredContent).toEqual({
      requestHandle: expect.any(String), status: 'PENDING_LOCAL_APPROVAL', expiresAt: expect.any(Number),
    })
    expect(JSON.stringify(request)).not.toContain('Fixture shop')
  })

  it('routes request_login through BrokerOperations without exposing a credential identifier', async () => {
    const store = new BrokerStore()
    const client = await connectedClient(store)
    const result = await client.callTool({
      name: 'credentials.request_login',
      arguments: { targetUrl: 'https://EXAMPLE.com:443/login', entryPath: '仕事/Example' },
    })
    expect(result.structuredContent).toMatchObject({
      requestHandle: expect.stringMatching(/^[A-Za-z0-9_-]{43}$/),
      status: 'PENDING_EXECUTION',
      expiresAt: expect.any(Number),
    })
    expect(JSON.stringify(result)).not.toMatch(/credentialId|username|password|entryId/)
  })

  it('defaults request_login to the Chrome extension and passes an explicit target on', async () => {
    const targets: unknown[] = []
    const operations: BrokerOperations = {
      candidatesForActiveTab: () => [],
      requestFill: () => ({ requestHandle: 'a'.repeat(43), status: 'PENDING_LOCAL_APPROVAL', expiresAt: 1 }),
      requestLogin: (_url, _path, target) => {
        targets.push(target)
        return { requestHandle: 'a'.repeat(43), status: target === 'desktop_browser' ? 'PENDING_LOCAL_APPROVAL' : 'PENDING_EXECUTION', expiresAt: 1 }
      },
      requestCredentialUse: () => ({ requestHandle: 'a'.repeat(43), status: 'PENDING_EXECUTION', expiresAt: 1 }),
      requestStatus: () => ({ requestHandle: 'a'.repeat(43), status: 'PENDING_EXECUTION', expiresAt: 1 }),
    }
    const client = await connectedOperations(operations)
    await client.callTool({ name: 'credentials.request_login', arguments: { targetUrl: 'https://example.com/login' } })
    await client.callTool({ name: 'credentials.request_login', arguments: { targetUrl: 'https://example.com/login', target: 'desktop_browser' } })
    expect(targets).toEqual(['chrome_extension', 'desktop_browser'])
  })

  it('rejects non-HTTPS and embedded-credential login targets', async () => {
    const client = await connectedClient(new BrokerStore())
    for (const targetUrl of ['http://example.com/login', 'https://user:pass@example.com/login']) {
      const result = await client.callTool({ name: 'credentials.request_login', arguments: { targetUrl } })
      expect(result.isError).toBe(true)
    }
  })
})
