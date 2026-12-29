import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { afterEach, describe, expect, it } from 'vitest'
import { decryptVaultEnvelope, encryptVaultDocument, generateSpaceDek, type VaultDocument } from '../../core'
import { documentFor, viewEntriesFromDocument } from '../../storage/vaultPersistence'
import { savedSearchesFromSettings, savedSearchesSettings } from './savedSearches'
import {
  EMPTY_TAG_COLORS, TAG_COLORS_SETTING, removeTagColor, renameTagColors, setTagColor, tagColorOf,
  tagColorsFromSettings, tagColorsSettings,
} from './tagColors'

const madeDirectories: string[] = []
const at = '2026-12-02T06:00:00.000Z'

afterEach(async () => {
  await Promise.all(madeDirectories.splice(0).map((directory) => rm(directory, { recursive: true, force: true })))
})

describe('tag colors', () => {
  it('is empty for both spaces when nothing or something malformed is stored', () => {
    expect(tagColorsFromSettings(undefined)).toEqual(EMPTY_TAG_COLORS)
    expect(tagColorsFromSettings({ [TAG_COLORS_SETTING]: 'red' })).toEqual(EMPTY_TAG_COLORS)
    expect(tagColorsFromSettings({ [TAG_COLORS_SETTING]: { personal: { 仕事: 7, '': 'red' }, shared: [] } })).toEqual(EMPTY_TAG_COLORS)
  })

  it('gives a tag the same color whatever its case, full-width form or spaces around "/"', () => {
    const colors = setTagColor(EMPTY_TAG_COLORS, 'personal', ' 仕事 / 顧客 ', 'red')
    expect(tagColorOf(colors, 'personal', '仕事/顧客')?.hex).toBe('#E5484D')
    expect(tagColorOf(colors, 'personal', '仕事／顧客')?.label).toBe('赤')
    expect(tagColorOf(colors, 'shared', '仕事/顧客')).toBeUndefined()
    expect(tagColorOf(colors, 'personal', '仕事')).toBeUndefined()
  })

  it('offers only the item color palette and clears a color with null', () => {
    expect(() => setTagColor(EMPTY_TAG_COLORS, 'personal', '仕事', 'teal')).toThrow()
    const colored = setTagColor(EMPTY_TAG_COLORS, 'shared', '仕事', 'blue')
    expect(setTagColor(colored, 'shared', '仕事', null)).toEqual(EMPTY_TAG_COLORS)
  })

  it('moves the colors of a renamed tag and its children, and keeps the color the new name already had', () => {
    let colors = setTagColor(EMPTY_TAG_COLORS, 'personal', '仕事', 'red')
    colors = setTagColor(colors, 'personal', '仕事/顧客', 'green')
    colors = setTagColor(colors, 'personal', '業務', 'purple')
    colors = setTagColor(colors, 'shared', '仕事', 'gray')

    const renamed = renameTagColors(colors, 'personal', '仕事', '業務')

    expect(tagColorOf(renamed, 'personal', '業務')?.id).toBe('purple')
    expect(tagColorOf(renamed, 'personal', '業務/顧客')?.id).toBe('green')
    expect(tagColorOf(renamed, 'personal', '仕事')).toBeUndefined()
    expect(tagColorOf(renamed, 'shared', '仕事')?.id).toBe('gray')
  })

  it('drops the color of a removed tag only', () => {
    let colors = setTagColor(EMPTY_TAG_COLORS, 'personal', '仕事', 'red')
    colors = setTagColor(colors, 'personal', '仕事/顧客', 'green')
    const removed = removeTagColor(colors, 'personal', '仕事')
    expect(tagColorOf(removed, 'personal', '仕事')).toBeUndefined()
    expect(tagColorOf(removed, 'personal', '仕事/顧客')?.id).toBe('green')
  })

  it('is written into the encrypted personal document beside the saved searches and read back from a real file', async () => {
    const previous: VaultDocument = {
      schemaVersion: 1, vaultId: 'vault-tag-colors', spaceId: 'space-tag-colors', name: '個人保管庫', createdAt: at, updatedAt: at,
      entries: [{ id: 'one', parentId: null, kind: 'login', title: '一件', urls: [], fields: [], tags: ['仕事/顧客'], favorite: false,
        environment: 'other', createdAt: at, updatedAt: at, updatedByDeviceId: 'device-before', revision: 1 }],
      tombstones: [], changes: [],
      settings: savedSearchesSettings([{ id: 'saved-1', name: '仕事', query: 'tag:仕事' }]),
    }
    const colors = setTagColor(setTagColor(EMPTY_TAG_COLORS, 'personal', '仕事/顧客', 'orange'), 'shared', '共有/経理', 'blue')
    const written = documentFor('personal', viewEntriesFromDocument(previous, 'personal'), previous.spaceId, previous,
      tagColorsSettings(colors), { deviceId: 'device-tag-colors', deviceName: '検査端末' })
    const dek = generateSpaceDek()
    const envelope = await encryptVaultDocument(written, dek, [], {
      name: 'argon2id', salt: 'tag-color-salt', userKekSalt: 'tag-color-user-salt', memoryKiB: 8, iterations: 1, parallelism: 1,
    })
    const directory = await mkdtemp(join(tmpdir(), 'kv-tag-colors-'))
    madeDirectories.push(directory)
    const path = join(directory, 'vault.encrypted.json')
    await writeFile(path, JSON.stringify(envelope), 'utf8')

    const read = await decryptVaultEnvelope(JSON.parse(await readFile(path, 'utf8')), dek)

    expect(tagColorsFromSettings(read.settings)).toEqual(colors)
    expect(savedSearchesFromSettings(read.settings)).toHaveLength(1)
    expect(await readFile(path, 'utf8')).not.toContain('orange')
  })
})
