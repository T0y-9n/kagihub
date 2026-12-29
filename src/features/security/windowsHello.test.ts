import { describe, expect, it } from 'vitest'
import { randomBytes, toBase64Url } from '../../core'
import { LocalVaultMissingError } from '../../storage/vaultPersistence'
import {
  createWindowsHelloChallenge,
  openWindowsHelloUserKek,
  sealWindowsHelloUserKek,
  windowsHelloEnableErrorMessage,
  WindowsHelloTargetMismatchError,
} from './windowsHello'

async function generateRealRsaKey(): Promise<CryptoKeyPair> {
  return await crypto.subtle.generateKey(
    { name: 'RSASSA-PKCS1-v1_5', modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' },
    false,
    ['sign', 'verify'],
  )
}

async function signWithRealRsa(key: CryptoKey, challenge: Uint8Array): Promise<Uint8Array> {
  return new Uint8Array(await crypto.subtle.sign('RSASSA-PKCS1-v1_5', key, challenge as BufferSource))
}

describe('Windows Hello user-key wrapping', () => {
  it('derives deterministic RSA signatures for the same challenge and distinct signatures for a different challenge', async () => {
    const pair = await generateRealRsaKey()
    const firstChallenge = await createWindowsHelloChallenge(randomBytes(32))
    const secondChallenge = await createWindowsHelloChallenge(randomBytes(32))

    const first = await signWithRealRsa(pair.privateKey, firstChallenge)
    const repeated = await signWithRealRsa(pair.privateKey, firstChallenge)
    const second = await signWithRealRsa(pair.privateKey, secondChallenge)

    expect(first).toEqual(repeated)
    expect(first).not.toEqual(second)
  })

  it('round-trips a real user key only with the matching real RSA signature', async () => {
    const pair = await generateRealRsaKey()
    const otherPair = await generateRealRsaKey()
    const userKek = randomBytes(32)
    const salt = randomBytes(32)
    const challenge = await createWindowsHelloChallenge(salt)
    const signature = await signWithRealRsa(pair.privateKey, challenge)
    const wrongSignature = await signWithRealRsa(otherPair.privateKey, challenge)

    const record = await sealWindowsHelloUserKek({ vaultId: crypto.randomUUID(), userId: crypto.randomUUID(), salt, signature, userKek })

    await expect(openWindowsHelloUserKek(record, signature)).resolves.toEqual(userKek)
    await expect(openWindowsHelloUserKek(record, wrongSignature)).rejects.toThrow()
  })

  it('rejects a Windows Hello record whose encrypted user key has an unexpected size', async () => {
    const pair = await generateRealRsaKey()
    const userKek = randomBytes(32)
    const salt = randomBytes(32)
    const challenge = await createWindowsHelloChallenge(salt)
    const signature = await signWithRealRsa(pair.privateKey, challenge)
    const record = await sealWindowsHelloUserKek({ vaultId: crypto.randomUUID(), userId: crypto.randomUUID(), salt, signature, userKek })

    await expect(openWindowsHelloUserKek({ ...record, wrappedKey: toBase64Url(randomBytes(49)) }, signature))
      .rejects.toThrow('Windows Hello wrapped key must be 48 bytes')
  })
})

describe('windowsHelloEnableErrorMessage', () => {
  it('keeps the Windows status code so the real cause is visible', () => {
    expect(windowsHelloEnableErrorMessage('NCryptCreatePersistedKey failed (0x80090027)'))
      .toBe('Windows Hello の鍵を作れませんでした（NCryptCreatePersistedKey 0x80090027）。')
  })

  it('shows the reasons that were written for the person', () => {
    expect(windowsHelloEnableErrorMessage(new WindowsHelloTargetMismatchError())).toBe('開いている金庫と解錠情報が一致しません。')
    expect(windowsHelloEnableErrorMessage(new LocalVaultMissingError('金庫が見つかりません。'))).toBe('金庫が見つかりません。')
  })

  it('keeps the generic message for a wrong passphrase or key file', () => {
    expect(windowsHelloEnableErrorMessage(new Error('decrypt failed')))
      .toBe('金庫パスフレーズ、key ファイル、Windows Hello を確認できませんでした。')
  })
})
