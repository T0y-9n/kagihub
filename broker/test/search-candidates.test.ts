import { randomBytes, randomUUID } from 'node:crypto'
import { isDeepStrictEqual } from 'node:util'
import { Client } from '@modelcontextprotocol/sdk/client/index.js'
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js'
import { expect, it } from 'vitest'
import { draftToEntry } from '../../src/features/vault/entryDraft'
import { buildExtensionCredentials } from '../../src/integrations/browserExtension'
import { handoffCandidates, metadataForActiveOrigin, validateCredential } from '../../extension/security.js'
import { createMcpServer } from '../src/mcp-server.js'
import { RemoteBrokerOperations } from '../src/remote-operations.js'
import { startBroker } from './handoff-harness.js'

it('searches authorized session metadata over authenticated HTTP and returns only anonymous reasons', async () => {
  const broker = await startBroker(randomBytes(32).toString('base64url'), `chrome-extension://${'a'.repeat(32)}`)
  const remote = new RemoteBrokerOperations(broker.config)
  const server = createMcpServer(remote)
  const client = new Client({ name: 'search-test', version: '1' })
  const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair()
  const origin = 'https://accounts.example'
  const privateText = randomUUID()
  const login = (title: string, url: string, aliases: string[]) => draftToEntry({
    title, url, searchAliases: aliases, searchPurpose: '支払の承認', description: privateText,
    parentId: null, kind: 'login', space: 'personal', environment: 'other', ownerLabel: privateText,
    username: privateText, password: randomUUID(), tags: privateText, favorite: false,
  })
  try {
    await server.connect(serverTransport)
    await client.connect(clientTransport)
    const credentials = buildExtensionCredentials([
      login('経理', origin, ['窓口', '北供給']), login('仕入', origin, ['旧経理', '供給']),
      login('別サイト', 'https://elsewhere.example', ['別件']),
    ])
    const accepted = credentials.map(validateCredential)
    expect(accepted.every(Boolean)).toBe(true)
    expect(accepted.every(value => !Object.hasOwn(value, 'searchHints'))).toBe(true)
    for (const profileHint of [privateText, '窓口']) {
      const forApp = handoffCandidates(accepted, { email: '', hosts: [], profileHint }, { appUnlock: true, appName: '別用途' })
      expect(forApp.length).toBe(0)
    }
    const body = { activeTab: { origin, tabId: 1, windowId: 1, documentId: randomUUID() },
      entries: metadataForActiveOrigin(accepted, origin), expiresAt: Date.now() + 60_000 }
    expect(JSON.stringify(body).includes(privateText)).toBe(false)
    const registered = await broker.call('extension', 'POST', '/v1/session', body)
    expect(registered.status).toBe(201)
    const denied = await broker.call('extension', 'POST', '/v1/local-mcp/search', { query: '経理' })
    expect(denied.status).toBe(403)
    const unauthenticated = await broker.rawCall('POST', '/v1/local-mcp/search', { query: '経理' }, {})
    expect(unauthenticated.status).toBe(401)
    const search = (query: string) => client.callTool({ name: 'credentials.search_candidates', arguments: { query } })
    const none = { state: 'none', candidates: [] }
    const both = await search('経理')
    expect(isDeepStrictEqual(both.structuredContent, { state: 'multiple', candidates: [
      { candidateLabel: 'candidate-1', reasons: ['title'] }, { candidateLabel: 'candidate-2', reasons: ['alias'] },
    ] })).toBe(true)
    const labels = await client.callTool({ name: 'credentials.candidates_for_active_tab', arguments: {} })
    const exactCandidates = labels.structuredContent?.candidates as Array<{ candidateLabel: string; handle: string }>
    expect(exactCandidates[1]?.candidateLabel === 'candidate-2').toBe(true)
    expect(/^[A-Za-z0-9_-]{43}$/u.test(exactCandidates[1]?.handle ?? '')).toBe(true)
    expect(isDeepStrictEqual((await search('供給')).structuredContent, {
      state: 'multiple', candidates: ['candidate-2', 'candidate-1'].map(candidateLabel => ({ candidateLabel, reasons: ['alias'] })),
    })).toBe(true)
    expect(isDeepStrictEqual((await search('仕入')).structuredContent, {
      state: 'single', candidates: [{ candidateLabel: 'candidate-2', reasons: ['title'] }],
    })).toBe(true)
    // Two words narrow the candidates: each word must hit some field of the same entry.
    expect(isDeepStrictEqual((await search('経理 窓口')).structuredContent, {
      state: 'single', candidates: [{ candidateLabel: 'candidate-1', reasons: ['title', 'alias'] }],
    })).toBe(true)
    for (const query of [privateText, '別件', 'elsewhere.example']) {
      expect(isDeepStrictEqual((await search(query)).structuredContent, none)).toBe(true)
    }
    expect((await search('   ')).isError).toBe(true)
    for (const [query, reason] of [['支払', 'purpose'], ['ＡＣＣＯＵＮＴＳ', 'host'], ['https://www.accounts.example:8443/login', 'host']] as const) {
      expect(isDeepStrictEqual((await search(query)).structuredContent, {
        state: 'multiple', candidates: ['candidate-1', 'candidate-2'].map(candidateLabel => ({ candidateLabel, reasons: [reason] })),
      })).toBe(true)
    }
    const revoked = await broker.call('extension', 'POST', `/v1/session/${(registered.body as { sessionId: string }).sessionId}/revoke`, {})
    expect(revoked.status).toBe(204)
    expect((await search('経理')).isError).toBe(true)
    const { searchMetadata: _omitted, ...oldCredential } = credentials[0]!
    const legacy = validateCredential(oldCredential)
    expect(legacy !== null).toBe(true)
    const registeredLegacy = await broker.call('extension', 'POST', '/v1/session', {
      ...body, entries: metadataForActiveOrigin([legacy], origin),
    })
    expect(registeredLegacy.status).toBe(201)
    expect(isDeepStrictEqual((await search('経理')).structuredContent, {
      state: 'single', candidates: [{ candidateLabel: 'candidate-1', reasons: ['title'] }],
    })).toBe(true)
    expect(isDeepStrictEqual((await search(privateText)).structuredContent, none)).toBe(true)
  } finally {
    await client.close()
    await server.close()
    await remote.close()
    await broker.close()
  }
})
