import type { AuthenticatedClientContext } from './brokerActionHandler'

/**
 * Test-only stand-in for the opaque value that the broker transport verifier will create.
 * This is not exported by the production module and is never evidence of real authentication.
 */
export function authenticatedClientContextFixture(
  overrides: Partial<{
    clientId: string
    keyId: string
    keyGeneration: number
    registrationRef: string
    realm: string
  }> = {},
): AuthenticatedClientContext {
  return Object.freeze({
    clientId: '3f2a1c8e-5b47-4d90-9c21-7e6f0a8b4d12',
    keyId: 'key-1',
    keyGeneration: 3,
    registrationRef: 'reg-1',
    realm: 'shared',
    ...overrides,
  }) as unknown as AuthenticatedClientContext
}
