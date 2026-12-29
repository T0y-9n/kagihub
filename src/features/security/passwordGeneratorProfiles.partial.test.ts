import { afterEach, expect, it } from 'vitest'
import { setLocale } from '../../i18n/translate'
import {
  addPasswordGeneratorProfile, createDefaultPasswordGeneratorProfileState, parsePasswordGeneratorProfileState,
  serializePasswordGeneratorProfileState, setDefaultPasswordGeneratorProfile, STANDARD_GENERATOR_PROFILE_ID, STANDARD_GENERATOR_SETTINGS,
} from './passwordGeneratorProfiles'

afterEach(() => setLocale('ja'))

it('keeps the readable profiles when one of them is not', () => {
  let state = createDefaultPasswordGeneratorProfileState()
  for (const id of ['a', 'b', 'c']) state = addPasswordGeneratorProfile(state, `profile ${id}`, STANDARD_GENERATOR_SETTINGS, id as ReturnType<typeof crypto.randomUUID>)
  const stored = JSON.parse(serializePasswordGeneratorProfileState(setDefaultPasswordGeneratorProfile(state, 'c'))) as { defaultProfileId: string; profiles: { name: string }[] }
  stored.profiles[1]!.name = 'x'.repeat(41)
  const read = parsePasswordGeneratorProfileState(JSON.stringify(stored))
  expect(read.profiles.map(profile => profile.id)).toEqual([STANDARD_GENERATOR_PROFILE_ID, 'a', 'c'])
  expect(read.defaultProfileId).toBe('c')
  stored.defaultProfileId = 'b'
  expect(parsePasswordGeneratorProfileState(JSON.stringify(stored)).defaultProfileId).toBe(STANDARD_GENERATOR_PROFILE_ID)
})

it('keeps the shown name of the built-in profile for itself in English too', () => {
  setLocale('en')
  expect(() => addPasswordGeneratorProfile(createDefaultPasswordGeneratorProfileState(), 'standard', STANDARD_GENERATOR_SETTINGS)).toThrow()
})
