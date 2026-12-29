import { expect, it } from 'vitest'
import { FULL_CHECK_INTERVAL_MS, isVerifiedRemote, rememberVerifiedRemote } from './verifiedRemote'

const remote = () => ({ baseUrl: 'https://sync.example.com', spaceId: crypto.randomUUID(), revision: 3, envelopeHash: 'hash-a', baseMac: 'mac-a' })

it('trusts only the exact Vault that was verified', () => {
  const seen = remote()
  expect(isVerifiedRemote(seen, 1_000)).toBe(false)
  rememberVerifiedRemote(seen, 1_000)
  expect(isVerifiedRemote(seen, 2_000)).toBe(true)
  for (const change of [{ baseUrl: 'https://other.example.com' }, { spaceId: crypto.randomUUID() }, { revision: 4 },
    { envelopeHash: 'hash-b' }, { envelopeHash: undefined }, { baseMac: 'mac-b' }]) {
    expect(isVerifiedRemote({ ...seen, ...change }, 2_000)).toBe(false)
  }
})

it('asks for a full read again after the interval, and when the clock went back', () => {
  const seen = remote()
  rememberVerifiedRemote(seen, 1_000)
  expect(isVerifiedRemote(seen, 1_000 + FULL_CHECK_INTERVAL_MS - 1)).toBe(true)
  expect(isVerifiedRemote(seen, 1_000 + FULL_CHECK_INTERVAL_MS)).toBe(false)
  expect(isVerifiedRemote(seen, 999)).toBe(false)
})

it('remembers nothing for a server that sends no hash', () => {
  const seen = { ...remote(), envelopeHash: undefined }
  rememberVerifiedRemote(seen, 1_000)
  expect(isVerifiedRemote(seen, 1_000)).toBe(false)
})
