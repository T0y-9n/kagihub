import { describe, expect, it } from 'vitest'
import { distributionRoot, parentStartedBeforeUs, samePath } from '../src/desktop-parent-guard.js'

const fileTime = (ms: number): string => String((BigInt(ms) + 11_644_473_600_000n) * 10_000n)

describe('desktop parent guard helpers', () => {
  it('takes the distribution root two folders above the running script, not from the environment', () => {
    expect(distributionRoot('file:///C:/Program%20Files/Key-Vault/broker/dist/daemon.js')).toBe('C:\\Program Files\\Key-Vault')
  })

  it('compares Windows paths regardless of case and separators', () => {
    expect(samePath('C:\\Program Files\\Key-Vault\\key-vault-desktop.exe', 'c:/program files/KEY-VAULT/key-vault-desktop.exe')).toBe(true)
    expect(samePath('C:\\Program Files\\Key-Vault\\key-vault-desktop.exe', 'C:\\Other\\key-vault-desktop.exe')).toBe(false)
  })

  it('accepts only a parent that started before this process (a reused parent pid started later)', () => {
    const own = Date.now() - 60_000
    expect(parentStartedBeforeUs(fileTime(own - 5_000), own)).toBe(true)
    expect(parentStartedBeforeUs(fileTime(own + 5_000), own)).toBe(false)
    expect(parentStartedBeforeUs('not a time', own)).toBe(false)
  })
})
