import { readFileSync } from 'node:fs'
import { describe, expect, it } from 'vitest'
import {
  unlockAttestationCanonicalBytes,
  type UnlockAttestationSubjectV1,
} from './unlockAttestationCanonical'

type ParityFixture = {
  schema_version: 1
  subject: UnlockAttestationSubjectV1
  canonical_utf8: string
  public_key_hex: string
  signature_hex: string
}

const fixture = JSON.parse(readFileSync(
  new URL('../../test/fixtures/unlock_attestation_v1.json', import.meta.url),
  'utf8',
)) as ParityFixture

function fromHex(value: string): Uint8Array {
  if (!/^(?:[0-9a-f]{2})+$/u.test(value)) throw new Error('INVALID_TEST_VECTOR')
  return Uint8Array.from(value.match(/../gu) ?? [], (byte) => Number.parseInt(byte, 16))
}

describe('UnlockAttestationV1 canonical bytes', () => {
  it('matches the shared UTF-8 bytes and Ed25519 signature vector', async () => {
    const bytes = unlockAttestationCanonicalBytes(fixture.subject)
    expect(new TextDecoder().decode(bytes)).toBe(fixture.canonical_utf8)

    const publicKey = await crypto.subtle.importKey(
      'raw',
      fromHex(fixture.public_key_hex) as BufferSource,
      { name: 'Ed25519' },
      false,
      ['verify'],
    )
    expect(await crypto.subtle.verify(
      { name: 'Ed25519' },
      publicKey,
      fromHex(fixture.signature_hex) as BufferSource,
      bytes as BufferSource,
    )).toBe(true)
  })

  it.each([
    { ...fixture.subject, version: 2 },
    { ...fixture.subject, unlockEpoch: -1 },
    { ...fixture.subject, issuedAt: '2026-02-30T07:00:00.123Z' },
    { ...fixture.subject, unexpected: true },
    { ...fixture.subject, challenge: { ...fixture.subject.challenge, version: 2 } },
    { ...fixture.subject, challenge: { ...fixture.subject.challenge, kernelGeneration: -1 } },
    { ...fixture.subject, challenge: { ...fixture.subject.challenge, unexpected: true } },
  ])('rejects non-canonical or open runtime shapes', (subject) => {
    expect(() => unlockAttestationCanonicalBytes(
      subject as unknown as UnlockAttestationSubjectV1,
    )).toThrow('UNLOCK_ATTESTATION_CANONICAL_INVALID')
  })
})
