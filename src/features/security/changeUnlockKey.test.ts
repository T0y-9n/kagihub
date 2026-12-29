import { expect, it } from 'vitest'
import { generateKeyFile } from '../../core'
import { assertUnlockKeyChanges } from './changeUnlockKey'

it('lets a leaked key file be replaced without inventing a new passphrase', async () => {
  const currentPassphrase = `vault-${crypto.randomUUID()}`
  const currentKeyFile = await generateKeyFile()
  const newKeyFile = await generateKeyFile()
  await expect(assertUnlockKeyChanges({ currentPassphrase, currentKeyFile, newPassphrase: currentPassphrase, newKeyFile })).resolves.toBeUndefined()
  await expect(assertUnlockKeyChanges({ currentPassphrase, currentKeyFile, newPassphrase: `next-${crypto.randomUUID()}`, newKeyFile: currentKeyFile })).resolves.toBeUndefined()
})

it('refuses a change that keeps both the passphrase and the key file', async () => {
  const passphrase = `vault-${crypto.randomUUID()}`
  const keyFile = await generateKeyFile()
  // Read again from its text: the same key file, not the same object.
  const sameKeyFile: unknown = JSON.parse(JSON.stringify(keyFile))
  await expect(assertUnlockKeyChanges({ currentPassphrase: passphrase, currentKeyFile: keyFile, newPassphrase: passphrase, newKeyFile: sameKeyFile }))
    .rejects.toThrow('今と同じ金庫パスフレーズには変更できません。')
})
