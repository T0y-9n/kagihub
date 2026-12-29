import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js'
import * as z from 'zod/v4'
import { requestCardFillBodySchema, requestLoginBodySchema, searchOutputShape, searchQuerySchema } from './schemas.js'
import type { SearchCandidateResult } from '../../shared/search-contract.js'
import { BrokerError } from './store.js'
import { describeFailure } from './failure-line.js'
import type { CardFillExpectation, PublicCandidate, PublicRequestStatus } from './types.js'
import type { InstallStatus } from './server-install.js'

export type LoginTarget = 'desktop_browser' | 'chrome_extension'

export interface BrokerOperations {
  searchCandidates?(query: string): SearchCandidateResult | Promise<SearchCandidateResult>
  candidatesForActiveTab(): PublicCandidate[] | Promise<PublicCandidate[]>
  requestFill(handle: string): PublicRequestStatus | Promise<PublicRequestStatus>
  requestCardFill?(expected: CardFillExpectation): PublicRequestStatus | Promise<PublicRequestStatus>
  requestLogin(targetUrl: string, entryPath?: string | null, target?: LoginTarget): PublicRequestStatus | Promise<PublicRequestStatus>
  requestCredentialUse(entryRef: string, operationKey: string): PublicRequestStatus | Promise<PublicRequestStatus>
  requestInstall?(dest: string, entryHint: string | null, operationKey: string): InstallStatus | Promise<InstallStatus>
  requestStatus(requestHandle: string): PublicRequestStatus | InstallStatus | Promise<PublicRequestStatus | InstallStatus>
}

function toolError(error: unknown) {
  const code = error instanceof BrokerError ? error.code : 'INTERNAL_ERROR'
  if (!(error instanceof BrokerError)) process.stderr.write(`KagiHub broker tool failed: ${describeFailure(error)}\n`)
  const body = { error: code }
  return {
    content: [{ type: 'text' as const, text: JSON.stringify(body) }],
    isError: true,
  }
}

function toolSuccess<T extends Record<string, unknown>>(body: T) {
  return {
    content: [{ type: 'text' as const, text: JSON.stringify(body) }],
    structuredContent: body,
  }
}

export function createMcpServer(store: BrokerOperations): McpServer {
  const server = new McpServer({ name: 'key-vault-credential-broker', version: '0.2.0' })

  const searchCandidates = store.searchCandidates?.bind(store)
  if (searchCandidates) server.registerTool('credentials.search_candidates', {
    title: 'Search authorized login metadata',
    description: 'Searches only entries registered for the active origin. Returns anonymous labels and matching categories. This read-only search creates no fill handle.',
    inputSchema: searchQuerySchema,
    outputSchema: searchOutputShape,
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
  }, async ({ query }) => {
    try {
      return toolSuccess(await searchCandidates(query))
    } catch (error) {
      return toolError(error)
    }
  })

  server.registerTool('credentials.candidates_for_active_tab', {
    title: 'List anonymous login candidates for the active browser tab',
    description: 'Lists anonymous candidates registered by the local browser extension for its exact active HTTPS or explicitly confirmed LAN HTTP origin. Does not search arbitrary URLs or return credential metadata or secrets.',
    inputSchema: z.strictObject({}),
    outputSchema: {
      candidates: z.array(z.strictObject({
        handle: z.string(),
        siteOrigin: z.string(),
        candidateLabel: z.string(),
        matchReason: z.literal('exact_origin'),
        expiresAt: z.number(),
      })),
    },
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: false, openWorldHint: false },
  }, async () => {
    try {
      return toolSuccess({ candidates: await store.candidatesForActiveTab() })
    } catch (error) {
      return toolError(error)
    }
  })

  server.registerTool('credentials.request_fill', {
    title: 'Request local browser approval to fill a login',
    description: 'Consumes one anonymous candidate handle and creates a short-lived request. A human must approve it in the local extension; this tool cannot obtain or fill secrets itself.',
    inputSchema: z.strictObject({ handle: z.string().regex(/^[A-Za-z0-9_-]{43}$/) }),
    outputSchema: {
      requestHandle: z.string(),
      status: z.literal('PENDING_LOCAL_APPROVAL'),
      expiresAt: z.number(),
    },
    annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: false },
  }, async ({ handle }) => {
    try {
      const status = await store.requestFill(handle)
      return toolSuccess({ ...status })
    } catch (error) {
      return toolError(error)
    }
  })

  server.registerTool('credentials.request_login', {
    title: 'Request a KagiHub login in a desktop or Chrome browser',
    description: 'Requests an HTTPS login without returning credentials. The default target is the Chrome extension, which checks the page address. The desktop_browser target is refused with DESKTOP_LOGIN_UNAVAILABLE, because the window that would receive the keys cannot be checked yet.',
    inputSchema: requestLoginBodySchema.extend({
      target: z.enum(['desktop_browser', 'chrome_extension']).optional().default('chrome_extension'),
    }),
    outputSchema: {
      requestHandle: z.string(),
      status: z.enum(['PENDING_EXECUTION', 'PENDING_LOCAL_APPROVAL']),
      expiresAt: z.number(),
    },
    annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: true },
  }, async ({ targetUrl, entryPath, target }) => {
    try {
      return toolSuccess({ ...await store.requestLogin(targetUrl, entryPath ?? null, target) })
    } catch (error) {
      return toolError(error)
    }
  })

  const requestCardFill = store.requestCardFill?.bind(store)
  if (requestCardFill) server.registerTool('credentials.request_card_fill', {
    title: 'Request filling a payment form',
    description: 'Targets the current HTTPS checkout page. The person checks the shop name, domain and amount on the extension approval screen and chooses the card. Returns no card data and does not submit the order.',
    inputSchema: requestCardFillBodySchema,
    outputSchema: { requestHandle: z.string(), status: z.literal('PENDING_LOCAL_APPROVAL'), expiresAt: z.number() },
    annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: true },
  }, async (expected) => {
    try { return toolSuccess({ ...await requestCardFill(expected) }) }
    catch (error) { return toolError(error) }
  })

  server.registerTool('credentials.use', {
    title: 'Use a shared credential in the active browser tab',
    description: 'Runs the same one-shot credential.use operation as KagiHub desktop and Chrome. Returns no credential value.',
    inputSchema: z.strictObject({ entryRef: z.string().uuid(), operationKey: z.string().uuid().optional() }),
    outputSchema: {
      requestHandle: z.string(),
      status: z.enum(['PENDING_EXECUTION', 'PENDING_LOCAL_APPROVAL', 'EXECUTING', 'FILLED', 'DENIED', 'EXPIRED', 'ABORTED', 'FAILED']),
      expiresAt: z.number(),
    },
    annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: true, openWorldHint: true },
  }, async ({ entryRef, operationKey }) => {
    try {
      return toolSuccess({ ...await store.requestCredentialUse(entryRef, operationKey ?? crypto.randomUUID()) })
    } catch (error) {
      return toolError(error)
    }
  })

  server.registerTool('credentials.install_to_server', {
    title: 'Install a secret on a server',
    description: 'Returns no secret value. The destination must be one that a person wrote in the vault.',
    inputSchema: z.strictObject({ dest: z.string().min(1).max(4096), entryHint: z.string().min(1).max(512).nullable().optional(), operationKey: z.string().uuid().optional() }),
    outputSchema: { requestHandle: z.string(), status: z.string(), resultCode: z.string().nullable() },
    annotations: { readOnlyHint: false, destructiveHint: true, idempotentHint: true, openWorldHint: true },
  }, async ({ dest, entryHint, operationKey }) => {
    try {
      if (!store.requestInstall) throw new BrokerError('BROKER_UNAVAILABLE')
      return toolSuccess({ ...await store.requestInstall(dest, entryHint ?? null, operationKey ?? crypto.randomUUID()) })
    } catch (error) { return toolError(error) }
  })

  server.registerTool('credentials.request_status', {
    title: 'Check a local browser fill request',
    description: 'Returns only the approval state of a short-lived request. Terminal results are delivered once and contain no credential data.',
    inputSchema: z.strictObject({ requestHandle: z.string().regex(/^[A-Za-z0-9_-]{43}$/) }),
    outputSchema: {
      requestHandle: z.string(),
      status: z.enum(['PENDING_EXECUTION', 'PENDING_LOCAL_APPROVAL', 'EXECUTING', 'FILLED', 'DENIED', 'EXPIRED', 'ABORTED', 'FAILED']),
      expiresAt: z.number().optional(),
      resultCode: z.string().nullable().optional(),
    },
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: false, openWorldHint: false },
  }, async ({ requestHandle }) => {
    try {
      return toolSuccess({ ...await store.requestStatus(requestHandle) })
    } catch (error) {
      return toolError(error)
    }
  })

  return server
}
