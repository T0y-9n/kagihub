import { describe, expect, it } from 'vitest'

import { decideDesktopAppPairing, pairingsForPerson, parsePendingAppPairing } from './desktopAppPairing'

const valid = {
  pairingId: 'a'.repeat(43),
  appId: 'code-rei-adapter-host',
  displayName: 'Code:Rei Adapter Host',
  binaryPath: 'C:\\Code-Rei\\adapter-host.exe',
  binarySha256: 'b'.repeat(64),
  expiresAt: 2_000,
}

describe('desktop app pairing boundary', () => {
  it('accepts the broker pairing shape without any credential value', () => {
    expect(parsePendingAppPairing(valid, 1_000)).toEqual(valid)
  })

  it('keeps a six-digit number and drops anything else', () => {
    expect(parsePendingAppPairing({ ...valid, code: '012345' }, 1_000)).toEqual({ ...valid, code: '012345' })
    expect(parsePendingAppPairing({ ...valid, code: '12345<b>' }, 1_000)).toEqual(valid)
  })

  it('rejects expired, malformed, and extra identity substitutes', () => {
    expect(parsePendingAppPairing(valid, 2_000)).toBeNull()
    expect(parsePendingAppPairing({ ...valid, pairingId: '../pairing' }, 1_000)).toBeNull()
    expect(parsePendingAppPairing({ ...valid, binarySha256: 'short' }, 1_000)).toBeNull()
  })

  it('does not ask a person about the desktop re-pairing itself (it approves its own request after an update)', () => {
    // 12-06 07:55: after installing 0.1.61 the desktop's own request flashed in the approval dialog, then vanished.
    const own = { ...valid, pairingId: 'c'.repeat(43), appId: 'key-vault-desktop', displayName: 'Key-Vault' }
    const cli = { ...valid, pairingId: 'd'.repeat(43), appId: 'key-vault-cli', displayName: 'Key-Vault CLI' }
    expect(pairingsForPerson([own, cli, valid], 1_000).map((item) => item.appId)).toEqual(['key-vault-cli', 'code-rei-adapter-host'])
    expect(pairingsForPerson([own, { ...cli, binarySha256: 'short' }], 1_000)).toEqual([])
  })

  it('cannot approve a native pairing outside the desktop', async () => {
    await expect(decideDesktopAppPairing(valid.pairingId, true)).rejects.toThrow('DESKTOP_REQUIRED')
  })
})
