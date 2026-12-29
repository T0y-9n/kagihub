import { describe, expect, test } from 'vitest'
import {
  addPasswordGeneratorProfile,
  createDefaultPasswordGeneratorProfileState,
  deletePasswordGeneratorProfile,
  generatePasswordList,
  generatorSettingsForProfile,
  PASSWORD_LIST_MAX,
  PASSWORD_LIST_MIN,
  parsePasswordGeneratorProfileState,
  renamePasswordGeneratorProfile,
  serializePasswordGeneratorProfileState,
  setDefaultPasswordGeneratorProfile,
  STANDARD_GENERATOR_PROFILE_ID,
  STANDARD_GENERATOR_SETTINGS,
  type PasswordGeneratorSettings,
} from './passwordGeneratorProfiles'

function settingsWith(change: Partial<PasswordGeneratorSettings>): PasswordGeneratorSettings {
  return { ...STANDARD_GENERATOR_SETTINGS, ...change }
}

describe('saved password generator profiles', () => {
  test('keeps a named profile through serialization and selects all of its settings', () => {
    const id = crypto.randomUUID()
    const settings = settingsWith({
      mode: 'words',
      words: { words: 8, separator: '.', capitalize: true, number: true },
    })
    const saved = addPasswordGeneratorProfile(createDefaultPasswordGeneratorProfileState(), '  長い単語  ', settings, id)
    const read = parsePasswordGeneratorProfileState(serializePasswordGeneratorProfileState(saved))

    expect(read.profiles.find(profile => profile.id === id)?.name).toBe('長い単語')
    expect(generatorSettingsForProfile(read, id)).toEqual(settings)
  })

  test('keeps the chosen default profile and falls back to the standard profile after deleting it', () => {
    const id = crypto.randomUUID()
    const added = addPasswordGeneratorProfile(createDefaultPasswordGeneratorProfileState(), '暗証番号', settingsWith({ mode: 'pin', pinLength: 8 }), id)
    const selected = setDefaultPasswordGeneratorProfile(added, id)
    const read = parsePasswordGeneratorProfileState(serializePasswordGeneratorProfileState(selected))

    expect(read.defaultProfileId).toBe(id)
    expect(deletePasswordGeneratorProfile(read, id).defaultProfileId).toBe(STANDARD_GENERATOR_PROFILE_ID)
  })

  test('rejects names that overlap after trimming and normalizing case', () => {
    const state = addPasswordGeneratorProfile(createDefaultPasswordGeneratorProfileState(), '仕事用', STANDARD_GENERATOR_SETTINGS, crypto.randomUUID())

    expect(() => addPasswordGeneratorProfile(state, '  仕事用  ', STANDARD_GENERATOR_SETTINGS, crypto.randomUUID())).toThrow('同じ名前の型があります')
    expect(() => addPasswordGeneratorProfile(state, '標準', STANDARD_GENERATOR_SETTINGS, crypto.randomUUID())).toThrow('同じ名前の型があります')
  })

  test('renames a user profile but keeps the standard profile immutable', () => {
    const id = crypto.randomUUID()
    const state = addPasswordGeneratorProfile(createDefaultPasswordGeneratorProfileState(), '前の名前', STANDARD_GENERATOR_SETTINGS, id)

    expect(renamePasswordGeneratorProfile(state, id, '後の名前').profiles.find(profile => profile.id === id)?.name).toBe('後の名前')
    expect(() => renamePasswordGeneratorProfile(state, STANDARD_GENERATOR_PROFILE_ID, '別名')).toThrow('標準は変更できません')
    expect(() => deletePasswordGeneratorProfile(state, STANDARD_GENERATOR_PROFILE_ID)).toThrow('標準は削除できません')
  })

  test.each([null, '', '{broken', '[]', '{}'])('uses only the standard profile for unreadable stored data: %s', raw => {
    expect(parsePasswordGeneratorProfileState(raw)).toEqual(createDefaultPasswordGeneratorProfileState())
  })

  test.each([
    ['character length below the minimum', settingsWith({ characters: { ...STANDARD_GENERATOR_SETTINGS.characters, length: 11 } })],
    ['character length above the maximum', settingsWith({ characters: { ...STANDARD_GENERATOR_SETTINGS.characters, length: 65 } })],
    ['word count below the minimum', settingsWith({ words: { ...STANDARD_GENERATOR_SETTINGS.words, words: 3 } })],
    ['word count above the maximum', settingsWith({ words: { ...STANDARD_GENERATOR_SETTINGS.words, words: 11 } })],
    ['PIN length below the minimum', settingsWith({ pinLength: 3 })],
    ['PIN length above the maximum', settingsWith({ pinLength: 13 })],
  ])('uses only the standard profile for an out-of-range %s', (_label, invalid) => {
    const raw = JSON.stringify({
      version: 1,
      defaultProfileId: 'outside',
      profiles: [{ id: 'outside', name: '範囲外', settings: invalid }],
    })

    expect(parsePasswordGeneratorProfileState(raw)).toEqual(createDefaultPasswordGeneratorProfileState())
  })

  test('uses only the standard profile when a saved character profile cannot generate a value', () => {
    const raw = JSON.stringify({
      version: 1,
      defaultProfileId: 'unusable',
      profiles: [{
        id: 'unusable',
        name: '文字なし',
        settings: settingsWith({
          characters: { ...STANDARD_GENERATOR_SETTINGS.characters, lowercase: false, uppercase: false, numbers: false, symbols: false },
        }),
      }],
    })

    expect(parsePasswordGeneratorProfileState(raw)).toEqual(createDefaultPasswordGeneratorProfileState())
  })

  test('does not save settings that cannot generate a value', () => {
    const unusable = settingsWith({
      characters: { ...STANDARD_GENERATOR_SETTINGS.characters, lowercase: false, uppercase: false, numbers: false, symbols: false },
    })

    expect(() => addPasswordGeneratorProfile(createDefaultPasswordGeneratorProfileState(), '文字なし', unusable, crypto.randomUUID()))
      .toThrow('文字種を1つ以上選んでください')
  })
})

describe('generating a list of passwords at once', () => {
  test('makes exactly the asked number of values at both ends of the range', () => {
    expect(PASSWORD_LIST_MIN).toBe(2)
    expect(PASSWORD_LIST_MAX).toBe(100)
    expect(generatePasswordList(STANDARD_GENERATOR_SETTINGS, 2)).toHaveLength(2)
    expect(generatePasswordList(STANDARD_GENERATOR_SETTINGS, 100)).toHaveLength(100)
  })

  test('never returns the same value twice, even where the space is small enough to collide', () => {
    // 100 four-digit PINs out of 10,000 collide in about 39% of draws; over 20 lists a duplicate
    // would almost surely appear unless the list draws again.
    const settings = settingsWith({ mode: 'pin', pinLength: 4 })
    for (let round = 0; round < 20; round += 1) {
      const list = generatePasswordList(settings, 100)
      expect(list).toHaveLength(100)
      expect(new Set(list).size).toBe(100)
    }
  })

  test('follows the character settings', () => {
    const settings = settingsWith({ mode: 'characters', characters: { ...STANDARD_GENERATOR_SETTINGS.characters, length: 30, uppercase: false, numbers: false, symbols: false } })
    for (const value of generatePasswordList(settings, 10)) expect(value).toMatch(/^[a-z]{30}$/)
  })

  test('follows the word and PIN settings', () => {
    const words = settingsWith({ mode: 'words', words: { words: 5, separator: '.', capitalize: false, number: false } })
    for (const value of generatePasswordList(words, 5)) expect(value.split('.')).toHaveLength(5)
    const pin = settingsWith({ mode: 'pin', pinLength: 8 })
    for (const value of generatePasswordList(pin, 5)) expect(value).toMatch(/^\d{8}$/)
  })

  test('refuses a count outside 2 to 100 or not a whole number', () => {
    for (const count of [1, 0, -3, 101, 2.5, Number.NaN]) {
      expect(() => generatePasswordList(STANDARD_GENERATOR_SETTINGS, count)).toThrow('2〜100個')
    }
  })

  test('passes on the error of unusable settings', () => {
    const unusable = settingsWith({ characters: { ...STANDARD_GENERATOR_SETTINGS.characters, lowercase: false, uppercase: false, numbers: false, symbols: false } })
    expect(() => generatePasswordList(unusable, 5)).toThrow('文字種を1つ以上選んでください')
  })
})
