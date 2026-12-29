import { describe, expect, it } from 'vitest'
import * as productionExports from './brokerActionHandler'
import {
  BrokerCredentialUseHandler,
  operationDigestForRequest,
  type BrokerAdapterCommandV1,
  type CredentialUseRequestV1,
  type RegisteredBrokerAdapter,
  type RegisteredCredentialBinding,
} from './brokerActionHandler'
import { authenticatedClientContextFixture } from './brokerActionHandler.testSupport'

const CLIENT_ID = '3f2a1c8e-5b47-4d90-9c21-7e6f0a8b4d12'
const GRANT_ID = '5f2a1c8e-5b47-4d90-9c21-7e6f0a8b4d12'

function request(overrides: Partial<CredentialUseRequestV1> = {}): CredentialUseRequestV1 {
  return {
    schemaVersion: 1,
    requestId: crypto.randomUUID(),
    commandRevision: 4,
    bindingId: 'binding-1',
    taskId: 'task-1',
    intentId: 'intent-1',
    purpose: 'site_login',
    realm: 'shared',
    operationKey: 'operation-1',
    action: { command: 'site_login', args: { targetOrigin: 'https://example.test' } },
    ...overrides,
  }
}

function binding(overrides: Partial<RegisteredCredentialBinding> = {}): RegisteredCredentialBinding {
  return {
    bindingId: 'binding-1',
    clientId: CLIENT_ID,
    keyId: 'key-1',
    keyGeneration: 3,
    registrationRef: 'reg-1',
    taskId: 'task-1',
    intentId: 'intent-1',
    purpose: 'site_login',
    realm: 'shared',
    adapterId: 'browser-login',
    command: 'site_login',
    grantId: GRANT_ID,
    credentialAlias: 'example-login',
    ...overrides,
  }
}

class InProcessProbeAdapter implements RegisteredBrokerAdapter {
  readonly adapterId = 'browser-login'
  readonly command = 'site_login' as const
  #calls = 0
  #lastCommand: BrokerAdapterCommandV1 | null = null
  #nextResult: unknown = { outcome: 'OK' }

  get calls(): number {
    return this.#calls
  }

  get lastCommand(): BrokerAdapterCommandV1 | null {
    return this.#lastCommand
  }

  set nextResult(value: unknown) {
    this.#nextResult = value
  }

  async execute(command: BrokerAdapterCommandV1): Promise<unknown> {
    this.#calls += 1
    this.#lastCommand = command
    return this.#nextResult
  }
}

function setup(bindingOverrides: Partial<RegisteredCredentialBinding> = {}) {
  const adapter = new InProcessProbeAdapter()
  const handler = new BrokerCredentialUseHandler({
    bindings: [binding(bindingOverrides)],
    adapters: [adapter],
  })
  return { adapter, handler }
}

describe('public boundary', () => {
  it('exports no authority factory, raw capability, or per-request callback entrypoint', () => {
    expect(Object.keys(productionExports).sort()).toEqual([
      'BrokerCredentialUseHandler',
      'operationDigestForRequest',
    ])
    const { handler } = setup()
    expect(handler.handle.length).toBe(2)
  })

  it('requires the transport-verified client identity to match the registered binding', async () => {
    const { adapter, handler } = setup()
    const stale = authenticatedClientContextFixture({ keyGeneration: 2 })
    await expect(handler.handle(stale, request())).resolves.toEqual({
      outcome: 'REFUSED',
      errorCode: 'GENERATION_STALE',
    })
    expect(adapter.calls).toBe(0)

    const wrongKey = authenticatedClientContextFixture({ keyId: 'key-2' })
    await expect(handler.handle(wrongKey, request())).resolves.toEqual({
      outcome: 'REFUSED',
      errorCode: 'CLIENT_UNKNOWN',
    })
    expect(adapter.calls).toBe(0)
  })
})

describe('stable operation identity', () => {
  it('uses one immutable entry snapshot across digest calculation and dispatch', async () => {
    const { adapter, handler } = setup()
    const mutableContext = {
      ...authenticatedClientContextFixture(),
    } as unknown as Record<string, unknown>
    const mutableRequest = request()
    const handling = handler.handle(
      mutableContext as unknown as Parameters<typeof handler.handle>[0],
      mutableRequest,
    )

    mutableContext.clientId = '4f2a1c8e-5b47-4d90-9c21-7e6f0a8b4d12'
    mutableContext.keyGeneration = 99
    mutableRequest.realm = 'mutated'
    mutableRequest.operationKey = 'mutated-operation'
    mutableRequest.action.args.targetOrigin = 'https://mutated.test'

    const result = await handling
    expect(adapter.calls).toBe(1)
    expect(adapter.lastCommand).toMatchObject({
      realm: 'shared',
      operationKey: 'operation-1',
      action: { args: { targetOrigin: 'https://example.test' } },
    })
    expect(result.outcome).toBe('RECORDED')
    if (result.outcome !== 'RECORDED') throw new Error('receipt missing')
    expect(result.receipt).toMatchObject({
      clientId: CLIENT_ID,
      keyGeneration: 3,
      realm: 'shared',
      operationKey: 'operation-1',
    })
  })

  it('excludes transport request id while binding logical operation fields', async () => {
    const first = request({ requestId: '11111111-1111-4111-8111-111111111111' })
    const retry = request({ requestId: '22222222-2222-4222-8222-222222222222' })
    expect(await operationDigestForRequest(first)).toBe(await operationDigestForRequest(retry))
    expect(
      await operationDigestForRequest(
        request({ action: { command: 'site_login', args: { targetOrigin: 'https://other.test' } } }),
      ),
    ).not.toBe(await operationDigestForRequest(first))
  })

  it('returns one immutable effect receipt for same-key retries with different request ids', async () => {
    const { adapter, handler } = setup()
    const context = authenticatedClientContextFixture()
    const first = await handler.handle(context, request())
    const retry = await handler.handle(context, request())
    expect(first).toEqual(retry)
    expect(adapter.calls).toBe(1)
    expect(first.outcome).toBe('RECORDED')
    if (first.outcome !== 'RECORDED') throw new Error('receipt missing')
    expect(first.receipt).not.toHaveProperty('requestId')
    expect(Object.isFrozen(first.receipt)).toBe(true)
  })

  it('same namespace with changed digest or revision conflicts before a second effect', async () => {
    const { adapter, handler } = setup()
    const context = authenticatedClientContextFixture()
    await handler.handle(context, request())
    await expect(
      handler.handle(
        context,
        request({ action: { command: 'site_login', args: { targetOrigin: 'https://other.test' } } }),
      ),
    ).resolves.toEqual({ outcome: 'REFUSED', errorCode: 'IDEMPOTENCY_CONFLICT' })
    await expect(handler.handle(context, request({ commandRevision: 5 }))).resolves.toEqual({
      outcome: 'REFUSED',
      errorCode: 'IDEMPOTENCY_CONFLICT',
    })
    expect(adapter.calls).toBe(1)
  })

  it('concurrent same-key retries share one in-flight effect and one receipt', async () => {
    const { adapter, handler } = setup()
    let finish: ((value: unknown) => void) | undefined
    adapter.nextResult = new Promise((resolve) => {
      finish = resolve
    })
    const context = authenticatedClientContextFixture()
    const first = handler.handle(context, request())
    const concurrentRetry = handler.handle(context, request())
    await new Promise((resolve) => setTimeout(resolve, 0))
    expect(adapter.calls).toBe(1)
    finish?.({ outcome: 'OK' })
    await expect(concurrentRetry).resolves.toEqual(await first)
  })

  it('client, generation, and realm are part of the effect namespace', async () => {
    const adapter = new InProcessProbeAdapter()
    const secondClient = '4f2a1c8e-5b47-4d90-9c21-7e6f0a8b4d12'
    const handler = new BrokerCredentialUseHandler({
      bindings: [
        binding(),
        binding({
          bindingId: 'binding-2',
          clientId: secondClient,
          grantId: '6f2a1c8e-5b47-4d90-9c21-7e6f0a8b4d12',
        }),
      ],
      adapters: [adapter],
    })
    await handler.handle(authenticatedClientContextFixture(), request())
    await handler.handle(
      authenticatedClientContextFixture({ clientId: secondClient }),
      request({ bindingId: 'binding-2' }),
    )
    expect(adapter.calls).toBe(2)
  })
})

describe('allowlisted action and receipt schemas', () => {
  it('rejects invalid binding and adapter metadata during composition', () => {
    const invalidBindings: RegisteredCredentialBinding[] = [
      binding({ clientId: 'not-a-uuid' }),
      binding({ keyGeneration: 0 }),
      binding({ realm: '' }),
      binding({ grantId: 'not-a-uuid' }),
      binding({ credentialAlias: '' }),
      binding({ adapterId: '' }),
      binding({ command: 'other' as RegisteredCredentialBinding['command'] }),
    ]
    for (const invalidBinding of invalidBindings) {
      expect(
        () =>
          new BrokerCredentialUseHandler({
            bindings: [invalidBinding],
            adapters: [new InProcessProbeAdapter()],
          }),
      ).toThrow('INVALID_BINDING_METADATA')
    }
    expect(
      () =>
        new BrokerCredentialUseHandler({
          bindings: [{ ...binding(), unexpected: 'metadata' } as RegisteredCredentialBinding],
          adapters: [new InProcessProbeAdapter()],
        }),
    ).toThrow('INVALID_BINDING_METADATA')
    const adapter = new InProcessProbeAdapter() as RegisteredBrokerAdapter & { unexpected?: string }
    adapter.unexpected = 'metadata'
    expect(
      () => new BrokerCredentialUseHandler({ bindings: [binding()], adapters: [adapter] }),
    ).toThrow('INVALID_ADAPTER_METADATA')
  })

  it('rejects plain HTTP origins before dispatch', async () => {
    const { adapter, handler } = setup()
    await expect(
      handler.handle(
        authenticatedClientContextFixture(),
        request({
          action: { command: 'site_login', args: { targetOrigin: 'http://example.test' } },
        }),
      ),
    ).resolves.toEqual({ outcome: 'REFUSED', errorCode: 'ACTION_ARG_NOT_ALLOWED' })
    expect(adapter.calls).toBe(0)
  })

  it('records adapter OK without verifiable effect evidence as AMBIGUOUS', async () => {
    const { adapter, handler } = setup()
    const result = await handler.handle(authenticatedClientContextFixture(), request())
    expect(result.outcome).toBe('RECORDED')
    if (result.outcome !== 'RECORDED') throw new Error('receipt missing')
    expect(result.receipt.outcome).toBe('AMBIGUOUS')
    expect(result.receipt.errorCode).toBe('ADAPTER_EFFECT_UNVERIFIED')
    expect(adapter.calls).toBe(1)
  })

  it('rejects unknown or secret-bearing action fields before dispatch', async () => {
    const { adapter, handler } = setup()
    const context = authenticatedClientContextFixture()
    await expect(
      handler.handle(context, {
        ...request(),
        action: {
          command: 'site_login',
          args: { targetOrigin: 'https://example.test', password: 'not-for-the-handler' },
        },
      } as CredentialUseRequestV1),
    ).resolves.toEqual({ outcome: 'REFUSED', errorCode: 'ACTION_ARG_NOT_ALLOWED' })
    await expect(
      handler.handle(
        context,
        request({
          action: { command: 'site_login', args: { targetOrigin: 'https://user:pass@example.test' } },
        }),
      ),
    ).resolves.toEqual({ outcome: 'REFUSED', errorCode: 'ACTION_ARG_SECRET_LIKE' })
    expect(adapter.calls).toBe(0)
  })

  it('freezes AMBIGUOUS after an invalid post-effect result and never executes it again', async () => {
    const { adapter, handler } = setup()
    adapter.nextResult = { outcome: 'OK', leakedValue: 'must-not-cross-boundary' }
    const context = authenticatedClientContextFixture()
    const first = await handler.handle(context, request())
    expect(first.outcome).toBe('RECORDED')
    if (first.outcome !== 'RECORDED') throw new Error('receipt missing')
    expect(first.receipt.outcome).toBe('AMBIGUOUS')
    expect(first.receipt.errorCode).toBe('RECEIPT_FIELD_NOT_ALLOWED')
    expect(JSON.stringify(first)).not.toContain('must-not-cross-boundary')
    expect(await handler.handle(context, request())).toEqual(first)
    expect(adapter.calls).toBe(1)
  })
})
