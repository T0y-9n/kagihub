import { expect, it } from 'vitest'
import { generatePassphrase } from './passphrase'
import { assessPassword } from './passwordSecurity'
import { STANDARD_GENERATOR_SETTINGS } from './passwordGeneratorProfiles'

it('calls the passphrase this app makes by default strong', () => {
  for (let draw = 0; draw < 200; draw += 1) {
    const phrase = generatePassphrase(STANDARD_GENERATOR_SETTINGS.words)
    expect(assessPassword(phrase).strength).toBe('strong')
  }
})

it('does not promote a short, repeated or hand-made phrase', () => {
  expect(assessPassword('stapling-unruly-hamster').strength).toBe('fair')
  expect(assessPassword('stapling-stapling-stapling-stapling-stapling-stapling').strength).not.toBe('strong')
  expect(assessPassword('hanako-suzuki-osaka-umeda-kitaku').strength).toBe('fair')
})
