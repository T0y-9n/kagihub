import { expect, it } from 'vitest'
import { passphraseCaution } from './SetupScreen'

it('cautions about a long but guessable passphrase and says nothing while it is short or once it is sound', () => {
  expect(passphraseCaution('aaaaaaaaaaaa')).toContain('推測されやすい')
  expect(passphraseCaution('aaaa')).toBeNull()
  expect(passphraseCaution('kT9#vW2!mR4@xQ7$')).toBeNull()
})
