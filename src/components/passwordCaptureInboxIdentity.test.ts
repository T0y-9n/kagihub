import { describe, expect, it } from 'vitest'
import { passwordCaptureInboxInstanceKey } from './passwordCaptureInboxIdentity'

const vault = {
  identity: { spaceIds: { personal: 'personal-space-a', shared: 'shared-space-a' } },
  personal: { envelope: { vaultId: 'personal-vault-a' } },
  shared: { envelope: { vaultId: 'shared-vault-a' } },
}

describe('passwordCaptureInboxInstanceKey', () => {
  it('keeps transient notice state bound to the extension and both vault identities', () => {
    const original = passwordCaptureInboxInstanceKey('extension-a', vault)
    expect(passwordCaptureInboxInstanceKey('extension-a', structuredClone(vault))).toBe(original)
    expect(passwordCaptureInboxInstanceKey('extension-b', vault)).not.toBe(original)
    expect(passwordCaptureInboxInstanceKey('extension-a', {
      ...vault, personal: { envelope: { vaultId: 'personal-vault-b' } },
    })).not.toBe(original)
    expect(passwordCaptureInboxInstanceKey('extension-a', {
      ...vault, identity: { spaceIds: { ...vault.identity.spaceIds, personal: 'personal-space-b' } },
    })).not.toBe(original)
    expect(passwordCaptureInboxInstanceKey('extension-a', {
      ...vault, identity: { spaceIds: { ...vault.identity.spaceIds, shared: 'shared-space-b' } },
    })).not.toBe(original)
    expect(passwordCaptureInboxInstanceKey('extension-a', {
      ...vault, shared: { envelope: { vaultId: 'shared-vault-b' } },
    })).not.toBe(original)
  })
})
