import { expect, it } from 'vitest'
import { bcryptPbkdf } from './bcryptPbkdf'

it('refuses a key file whose round count would freeze the screen, saying why', async () => {
  await expect(bcryptPbkdf(crypto.getRandomValues(new Uint8Array(8)), crypto.getRandomValues(new Uint8Array(16)), 1_001, 48)).rejects.toThrow('1001')
})
