import { REAL_SVG, REAL_WEBP, realIco, realPng } from '../../../test/fixtures/real-images.mjs'
import { describe, expect, it } from 'vitest'
import { mergeVaultDocuments } from '../../core/merge'
import { documentFor, documentWithoutHistory, viewEntriesFromDocument } from '../../storage/vaultPersistence'
import { attachmentPool } from './attachments'
import {
  CUSTOM_ICON_MAX_SOURCE_BYTES, checkCustomIconSource, createCustomIcon, customIconDataUrl, customIconKdbxUuid,
} from './customIcons'
import { draftToEntry } from './entryDraft'
import type { EntryDraft, VaultEntry } from './types'


const hex = (bytes: ArrayBuffer) => Array.from(new Uint8Array(bytes), (byte) => byte.toString(16).padStart(2, '0')).join('')

function login(id: string, title: string): VaultEntry {
  return {
    id, parentId: null, kind: 'login', title, description: '', environment: 'cloud', ownerLabel: '', url: 'https://example.test/',
    fields: [{ id: `${id}-u`, label: 'ログインID', purpose: 'username', value: 'taro', sensitive: false, autofill: true }],
    tags: [], favorite: false, updatedAt: '2026-12-02T00:00:00.000Z', space: 'personal',
  }
}

// ---------------------------------------------------------------- tests

describe('checking a chosen image', () => {
  it('tells PNG, ICO and WebP apart by their first bytes', () => {
    const png = realPng(4, 4, [10, 120, 60, 255])

    expect(checkCustomIconSource(png)).toBe('image/png')
    expect(checkCustomIconSource(realIco(png))).toBe('image/x-icon')
    expect(checkCustomIconSource(REAL_WEBP)).toBe('image/webp')
  })

  it('refuses SVG even when it would be small', () => {
    expect(() => checkCustomIconSource(REAL_SVG)).toThrow(/SVG/)
  })

  it('refuses a file that is not an image whatever its name says', () => {
    expect(() => checkCustomIconSource(new TextEncoder().encode('just some text, renamed to icon.png'))).toThrow(/PNG/)
  })

  it('refuses an image over 256 KiB before looking at it', () => {
    const big = new Uint8Array(CUSTOM_ICON_MAX_SOURCE_BYTES + 1)
    big.set(realPng(1, 1, [0, 0, 0, 255]))

    expect(CUSTOM_ICON_MAX_SOURCE_BYTES).toBe(256 * 1024)
    expect(() => checkCustomIconSource(big)).toThrow(/256 KB/)
  })
})

describe('stored icons', () => {
  it('names the stored icon by the SHA-256 of its bytes and shows it as a data URL', async () => {
    const png = realPng(64, 64, [200, 30, 30, 255])

    const icon = await createCustomIcon(png)

    expect(icon.id).toBe(hex(await crypto.subtle.digest('SHA-256', png)))
    expect(icon.blob.id).toBe(icon.id)
    expect(await customIconDataUrl([icon.blob], icon.id)).toBe(`data:image/png;base64,${Buffer.from(png).toString('base64')}`)
  })

  it('shows nothing for a missing icon or content whose hash does not match', async () => {
    const first = await createCustomIcon(realPng(2, 2, [1, 2, 3, 255]))
    const second = await createCustomIcon(realPng(2, 2, [9, 9, 9, 255]))

    expect(await customIconDataUrl([], first.id)).toBeUndefined()
    expect(await customIconDataUrl([{ id: first.id, data: second.blob.data }], first.id)).toBeUndefined()
  })

  it('refuses to store an SVG even when it arrives from an import', async () => {
    await expect(createCustomIcon(REAL_SVG)).rejects.toThrow(/SVG/)
  })

  it('gives the same KeePass icon UUID for the same image', async () => {
    const icon = await createCustomIcon(realPng(3, 3, [5, 5, 5, 255]))

    expect(customIconKdbxUuid(icon.id)).toBe(customIconKdbxUuid(icon.id))
    expect(Buffer.from(customIconKdbxUuid(icon.id), 'base64')).toHaveLength(16)
  })
})

describe('icons in the encrypted space document', () => {
  it('keeps one copy of an image used by two items and reads the reference back', async () => {
    const icon = await createCustomIcon(realPng(64, 64, [0, 90, 200, 255]))
    const entries = [{ ...login('a', 'A'), customIcon: icon.id }, { ...login('b', 'B'), customIcon: icon.id }]

    const document = documentFor('personal', entries, 'space-1', undefined, { attachmentBlobs: [icon.blob] })

    expect(attachmentPool(document.settings).map((blob) => blob.id)).toEqual([icon.id])
    expect(document.entries.map((entry) => entry.customIcon)).toEqual([icon.id, icon.id])
    expect(viewEntriesFromDocument(document, 'personal').map((entry) => entry.customIcon)).toEqual([icon.id, icon.id])
  })

  it('keeps the image while an old version still shows it and lets it go with the history', async () => {
    const icon = await createCustomIcon(realPng(64, 64, [0, 90, 200, 255]))
    const first = documentFor('personal', [{ ...login('a', 'A'), customIcon: icon.id }], 'space-1', undefined, { attachmentBlobs: [icon.blob] })

    const removed = documentFor('personal', [login('a', 'A')], 'space-1', first)

    expect(removed.entries[0]!.customIcon).toBeUndefined()
    expect(attachmentPool(removed.settings).map((blob) => blob.id)).toEqual([icon.id])
    expect(attachmentPool(documentWithoutHistory(removed, '2026-12-02T01:00:00.000Z').settings)).toEqual([])
  })

  it('an icon change makes a new version, so history can bring the old icon back', async () => {
    const icon = await createCustomIcon(realPng(64, 64, [0, 90, 200, 255]))
    const first = documentFor('personal', [login('a', 'A')], 'space-1')

    const changed = documentFor('personal', [{ ...login('a', 'A'), customIcon: icon.id }], 'space-1', first, { attachmentBlobs: [icon.blob] })

    expect(changed.entries[0]!.revision).toBe(2)
    expect(changed.entryVersions?.[0]?.snapshot.customIcon).toBeUndefined()
  })

  it('editing the item in the dialog keeps its icon', async () => {
    const icon = await createCustomIcon(realPng(8, 8, [0, 0, 0, 255]))
    const previous = { ...login('a', 'A'), customIcon: icon.id }
    const draft: EntryDraft = {
      id: 'a', parentId: null, kind: 'login', title: '名前を直した', url: previous.url, username: 'taro', password: '',
      description: '', environment: 'cloud', ownerLabel: '', tags: '', favorite: false, space: 'personal',
    }

    expect(draftToEntry(draft, previous).customIcon).toBe(icon.id)
  })

  it('a sync keeps an icon chosen on one device while the other renames the item', async () => {
    const icon = await createCustomIcon(realPng(8, 8, [40, 40, 40, 255]))
    const base = documentFor('personal', [login('a', 'A')], 'space-1')
    const local = documentFor('personal', [{ ...login('a', 'A'), customIcon: icon.id }], 'space-1', base, { attachmentBlobs: [icon.blob] })
    const remote = documentFor('personal', [login('a', 'Renamed')], 'space-1', base)

    const result = mergeVaultDocuments(base, local, remote)

    expect(result.hasConflicts).toBe(false)
    expect(result.document.entries[0]).toMatchObject({ title: 'Renamed', customIcon: icon.id })
    expect(attachmentPool(result.document.settings).map((blob) => blob.id)).toEqual([icon.id])
  })
})
