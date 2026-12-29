// The main window in English: the sidebar, the list, the details and the labels built in .ts
// modules must carry no Japanese, neither in the text nor in title, aria-label or placeholder.
import { renderToStaticMarkup } from 'react-dom/server'
import { afterEach, describe, expect, it } from 'vitest'
import { AttachmentsSection } from '../components/AttachmentsSection'
import { BulkQuickActions } from '../components/BulkQuickActions'
import { DetailPane } from '../components/DetailPane'
import { EntryList } from '../components/EntryList'
import { ExportQuickAction } from '../components/ExportDialog'
import { quickActionsLabel } from '../components/quick_action_state'
import { SavedSearchMenu } from '../components/SavedSearchMenu'
import { SiteRotationPanel } from '../components/SiteRotationPanel'
import { TreePane } from '../components/TreePane'
import { codeReiSigningFailure } from '../features/security/codeReiSigning'
import { DEFAULT_KEYBOARD_SHORTCUTS, keyboardShortcutLabel } from '../features/shortcuts/keyboardShortcuts'
import { kindLabel } from '../features/vault/itemKinds'
import { buildTagTree } from '../features/vault/tagTree'
import { buildTree, type VaultEntry } from '../features/vault/types'
import { classifyVaultSyncError } from '../sync/vaultSync'
import { setLocale } from './index'

const JAPANESE = /[぀-ヿ㐀-鿿！-｠]/u
const at = '2026-12-02T06:00:00.000Z'

/** Every piece of visible text and every title, aria-label and placeholder that still has Japanese. */
function japaneseLeft(html: string): string[] {
  const text = html.replace(/<[^>]+>/gu, '\n').split('\n')
  const attributes = [...html.matchAll(/\s(?:title|aria-label|placeholder)="([^"]*)"/gu)].map((match) => match[1])
  return [...new Set([...text, ...attributes].filter((value) => JAPANESE.test(value)))]
}

function login(id: string, parentId: string | null, extra: Partial<VaultEntry> = {}): VaultEntry {
  return {
    id, parentId, kind: 'login', title: `Example ${id}`, url: 'https://example.test', urlRules: [], tags: ['work'], favorite: false,
    description: '', environment: 'other', ownerLabel: '', createdAt: at, updatedAt: at, space: 'personal',
    fields: [
      { id: `${id}-user`, label: 'ID', purpose: 'username', value: 'someone', sensitive: false, autofill: true },
      { id: `${id}-pass`, label: 'Password', purpose: 'password', value: 'abc', sensitive: true, autofill: true },
    ],
    ...extra,
  }
}

const folder: VaultEntry = { ...login('folder', null), kind: 'group', title: 'Work', fields: [] }
const first = login('a', folder.id)
const second = login('b', folder.id)
const entries = [folder, first, second]
const refuse = () => { throw new Error('no interaction while rendering') }

afterEach(() => { setLocale('ja') })

describe('the main window in English', () => {
  it('shows the sidebar with its services, tags and buttons in English', () => {
    setLocale('en')
    const html = renderToStaticMarkup(<TreePane tree={buildTree(entries)} selectedId={first.id} space="shared" onSelect={refuse} onCreate={refuse}
      tagTree={buildTagTree(entries)} selectedTag={null} tagColor={() => undefined} onTagSelect={refuse} />)
    expect(japaneseLeft(html)).toEqual([])
  })

  it('shows the saved search button in English', () => {
    setLocale('en')
    const html = renderToStaticMarkup(<SavedSearchMenu query="tag:work" onApply={refuse} store={{ read: async () => [], save: async (next) => next }} />)
    expect(japaneseLeft(html)).toEqual([])
  })

  it('shows the list, its selection actions and its sort choices in English', () => {
    setLocale('en')
    const list = renderToStaticMarkup(<EntryList entries={[first, second]} allEntries={entries} selectedId={first.id} selectedIds={new Set([first.id, second.id])}
      search="" heading="Work" sort="title" tags={[{ label: 'work', count: 2 }]} selectedTag={null} onTagChange={refuse} onSortChange={refuse}
      onSelect={refuse} onCreate={refuse} onClearSelection={refuse} />)
    const bulk = renderToStaticMarkup(<BulkQuickActions count={2} groups={[{ id: folder.id, title: 'Work' }]} tags={['work']}
      onMove={async () => undefined} onAddTag={async () => undefined} onRemoveTag={async () => undefined}
      onFavorite={async () => undefined} onArchive={async () => undefined} onDelete={async () => undefined} onClear={refuse} />)
    expect(japaneseLeft(list)).toEqual([])
    expect(japaneseLeft(bulk)).toEqual([])
  })

  it('shows the details of a login with a weak password in English', () => {
    setLocale('en')
    const html = renderToStaticMarkup(<DetailPane entry={first} allEntries={entries} mode="advanced" onEdit={refuse} onDelete={refuse} onArchive={refuse} />)
    expect(japaneseLeft(html)).toEqual([])
  })

  it('shows the site password change section and the attachment limit in English', () => {
    setLocale('en')
    const rotation = renderToStaticMarkup(<SiteRotationPanel entry={first} current={() => first} save={async () => undefined} />)
    const attachments = renderToStaticMarkup(<AttachmentsSection entry={first} onAttach={async () => undefined} />)
    expect(rotation).not.toBe('')
    expect(japaneseLeft(rotation)).toEqual([])
    expect(japaneseLeft(attachments)).toEqual([])
  })

  it('names kinds, actions, shortcuts, sync states and signing failures in English', () => {
    setLocale('en')
    const labels = [
      kindLabel('login'), kindLabel('group'), kindLabel('card'),
      quickActionsLabel(0), quickActionsLabel(2),
      keyboardShortcutLabel(DEFAULT_KEYBOARD_SHORTCUTS, 'show-shortcuts'),
      classifyVaultSyncError(new TypeError('offline'), true).label,
      classifyVaultSyncError(new Error('x'), false).label,
      codeReiSigningFailure(new Error('SIGNING_REGISTRY_BINDING_MISMATCH'), false).message,
      codeReiSigningFailure(new Error('CURRENT_DEVICE_UNAVAILABLE'), false).message,
      codeReiSigningFailure(new Error('SIGNING_DEVICE_SHARED_WITH_DESKTOP'), true).message,
    ]
    expect(labels.filter((label) => JAPANESE.test(label))).toEqual([])
  })

  it('names the export entry of the import and export menu in English', () => {
    setLocale('en')
    expect(japaneseLeft(renderToStaticMarkup(<ExportQuickAction onOpen={() => undefined} />))).toEqual([])
  })
})
