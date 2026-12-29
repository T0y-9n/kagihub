import { describe, expect, it } from 'vitest'
import { currentRevisionFromConflict } from './signingState'

describe('reading the registry revision from a refused first signing-key registration', () => {
  it('returns the revision the server sent with a stale-revision 409', () => {
    // The body is what the production PHP server returned on 2026-12-03 for a second device that sent If-Match "0"
    // (xserver/tests/signing_multi_device.php). A new device cannot read the registry before it has a key, so this
    // is the only place it learns the revision to send.
    const body = { error: { code: 'REVISION_CONFLICT', message: 'Signing registry has a newer revision', requestId: 'r', currentRevision: 2 } }
    expect(currentRevisionFromConflict(409, body)).toBe(2)
  })

  it('does not retry for other refusals', () => {
    expect(currentRevisionFromConflict(409, { error: { code: 'REVISION_CONFLICT', message: 'Signing key is revoked' } })).toBeNull()
    expect(currentRevisionFromConflict(503, { error: { code: 'INCOMPATIBLE_CLIENT', currentRevision: 2 } })).toBeNull()
    expect(currentRevisionFromConflict(409, { error: { code: 'REVISION_CONFLICT', currentRevision: -1 } })).toBeNull()
    expect(currentRevisionFromConflict(409, null)).toBeNull()
  })
})
