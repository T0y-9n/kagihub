import { renderToStaticMarkup } from 'react-dom/server'
import { describe, expect, it } from 'vitest'
import { REAL_SVG, realPng } from '../../test/fixtures/real-images.mjs'
import { createCustomIcon, customIconDataUrl } from '../features/vault/customIcons'
import { draftToEntry } from '../features/vault/entryDraft'
import type { VaultEntry } from '../features/vault/types'
import { CustomIconContext, customIconKey } from './customIconContext'
import { DetailPane } from './DetailPane'
import { EntryDialog } from './EntryDialog'
import { EntryList } from './EntryList'

const common = { description: '', environment: 'other' as const, ownerLabel: '', tags: '', favorite: false, space: 'personal' as const }
const handlers = { onChooseCustomIcon: async () => undefined, onRemoveCustomIcon: async () => undefined }

async function withIcon(): Promise<{ entry: VaultEntry; sources: Map<string, string>; url: string }> {
  const icon = await createCustomIcon(realPng(64, 64, [12, 140, 90, 255]))
  const url = (await customIconDataUrl([icon.blob], icon.id))!
  const entry = { ...draftToEntry({ ...common, kind: 'login', title: '絵柄の項目', url: 'https://icon.test/', username: 'u', password: 'p', parentId: null }), customIcon: icon.id }
  return { entry, sources: new Map([[customIconKey('personal', icon.id), url]]), url }
}

describe('item icons on screen', () => {
  it('the list row shows the picked image at the line icon size', async () => {
    const { entry, sources, url } = await withIcon()

    const html = renderToStaticMarkup(<CustomIconContext.Provider value={sources}><EntryList entries={[entry]} allEntries={[entry]} selectedId={null}
      selectedIds={new Set()} search="" heading="個人" sort="title" tags={[]} selectedTag={null} onTagChange={() => undefined} onSortChange={() => undefined}
      onSelect={() => undefined} onCreate={() => undefined} onClearSelection={() => undefined} /></CustomIconContext.Provider>)

    expect(html).toContain(`<img src="${url}" width="19" height="19" alt="項目の絵柄"`)
  })

  it('the detail pane shows the picked image, and the line icon while the image is not available', async () => {
    const { entry, sources, url } = await withIcon()
    const detail = (value: ReadonlyMap<string, string>) => renderToStaticMarkup(<CustomIconContext.Provider value={value}>
      <DetailPane entry={entry} allEntries={[entry]} mode="simple" onEdit={() => undefined} onDelete={() => undefined} /></CustomIconContext.Provider>)

    expect(detail(sources)).toContain(`<img src="${url}" width="23" height="23"`)
    expect(detail(new Map())).not.toContain('<img')
  })

  it('the edit dialog offers picking a local image in the detailed settings for people who may write', async () => {
    const { entry } = await withIcon()
    const dialog = (mode: 'simple' | 'advanced', withHandlers: boolean) => renderToStaticMarkup(<EntryDialog entry={entry} parentId={null} allEntries={[entry]}
      currentSpace="personal" mode={mode} onSave={() => undefined} onClose={() => undefined} {...(withHandlers ? { customIcon: handlers } : {})} />)

    const advanced = dialog('advanced', true)
    expect(advanced).toContain('項目の絵柄')
    const accept = /accept="([^"]*)"/.exec(advanced.slice(advanced.indexOf('項目の絵柄')))?.[1] ?? ''
    expect(accept).toContain('image/png,image/jpeg,image/webp,image/x-icon')
    expect(accept).not.toContain('svg')
    expect(advanced).toContain('画像を付け替える')
    expect(advanced).toContain('絵柄を外す')
    expect(dialog('simple', true)).not.toContain('項目の絵柄')
    expect(dialog('advanced', false)).not.toContain('画像を付け替える')
  })

  it('a stored SVG is never shown even if one got into the pool', async () => {
    const sha = Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256', REAL_SVG)), (byte) => byte.toString(16).padStart(2, '0')).join('')

    expect(await customIconDataUrl([{ id: sha, data: Buffer.from(REAL_SVG).toString('base64url') }], sha)).toBeUndefined()
  })
})
