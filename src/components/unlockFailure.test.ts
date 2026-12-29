import { describe, expect, it } from 'vitest'
import { VaultCryptoError } from '../core/crypto'
import { LocalVaultMissingError } from '../storage/vaultPersistence'
import { unlockFailureText } from './unlockFailure'

describe('what the lock screen says when opening fails', () => {
  it('blames the passphrase or key file only when they were what failed', () => {
    expect(unlockFailureText(new VaultCryptoError())).toBe('パスフレーズまたは key ファイルが正しくありません。')
    expect(unlockFailureText(new Error('key file'))).toBe('パスフレーズまたは key ファイルが正しくありません。')
  })
  it('says the vault could not be read when the storage failed or is empty', () => {
    const text = 'この端末の金庫を読み込めませんでした。アプリを開き直しても続く場合は、バックアップから復元してください。'
    expect(unlockFailureText(new DOMException('gone', 'InvalidStateError'))).toBe(text)
    expect(unlockFailureText(new DOMException('failed', 'UnknownError'))).toBe(text)
    expect(unlockFailureText(new LocalVaultMissingError('missing'))).toBe(text)
  })
  it('does not take a failed decryption for a storage failure', () => {
    expect(unlockFailureText(new DOMException('decrypt', 'OperationError'))).toBe('パスフレーズまたは key ファイルが正しくありません。')
  })
})
