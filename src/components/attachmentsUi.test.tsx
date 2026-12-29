import { renderToStaticMarkup } from 'react-dom/server'
import { describe, expect, it } from 'vitest'
import { createAttachment } from '../features/vault/attachments'
import { draftToEntry } from '../features/vault/entryDraft'
import type { EntryDraft, VaultEntry } from '../features/vault/types'
import { DetailPane } from './DetailPane'
import { EntryDialog } from './EntryDialog'

function saved(kind: EntryDraft['kind'], title: string): VaultEntry {
  return draftToEntry({ kind, title, url: '', username: '', password: '', parentId: null, description: '', environment: 'other',
    ownerLabel: '', tags: '', favorite: false, space: 'personal', itemValues: kind === 'note' ? { 'note-body': '本文' } : undefined })
}

const handlers = {
  onAttach: async () => undefined,
  onSaveAttachment: async () => undefined,
  onRemoveAttachment: async () => undefined,
}

const detail = (entry: VaultEntry, withHandlers = true) => renderToStaticMarkup(<DetailPane entry={entry} allEntries={[entry]} mode="simple"
  onEdit={() => undefined} onDelete={() => undefined} {...(withHandlers ? handlers : {})} />)

describe('attachments in the detail pane', () => {
  it('lists each file with its size and offers save and remove, plus adding with the limit stated', async () => {
    const one = await createAttachment({ name: 'backup-codes.txt', type: 'text/plain', bytes: new Uint8Array(2048) })
    const two = await createAttachment({ name: '免許証の写真.jpg', type: 'image/jpeg', bytes: new Uint8Array(900) })
    const html = detail({ ...saved('login', 'Example'), attachments: [one.attachment, two.attachment] })

    expect(html).toContain('添付ファイル')
    expect(html).toContain('backup-codes.txt')
    expect(html).toContain('2.0 KB')
    expect(html).toContain('免許証の写真.jpg')
    expect(html).toContain('900 B')
    expect(html).toContain('aria-label="backup-codes.txtを保存"')
    expect(html).toContain('aria-label="backup-codes.txtを外す"')
    expect(html).toContain('type="file"')
    expect(html).toContain('1 ファイル 4 MB まで')
  })

  it('every item kind but a folder can carry files', () => {
    for (const kind of ['login', 'note', 'card', 'identity', 'license', 'bank', 'wifi', 'server', 'env'] as const) expect(detail(saved(kind, kind))).toContain('ファイルを付ける')
    expect(detail(saved('group', 'まとめる場所'))).not.toContain('添付ファイル')
  })

  it('shows nothing to add when the pane cannot save (no handlers)', () => {
    expect(detail(saved('login', 'Example'), false)).not.toContain('ファイルを付ける')
  })

  it('the edit dialog does not show attachments as fields', async () => {
    const one = await createAttachment({ name: 'only-in-detail.txt', type: 'text/plain', bytes: new Uint8Array(3) })
    const entry = { ...saved('login', 'Example'), attachments: [one.attachment] }
    const html = renderToStaticMarkup(<EntryDialog entry={entry} parentId={null} allEntries={[entry]}
      currentSpace="personal" mode="advanced" onSave={() => undefined} onClose={() => undefined} />)

    expect(html).not.toContain('only-in-detail.txt')
  })

  // 2026-12-01: the user looked for "attach a file" in the edit dialog (KeePass and 1Password both
  // offer it there) and did not find it; the section was only in the detail pane.
  it('the edit dialog of a saved item offers the same attachments section when given the handlers', async () => {
    const one = await createAttachment({ name: 'in-edit.txt', type: 'text/plain', bytes: new Uint8Array(3) })
    const entry = { ...saved('login', 'Example'), attachments: [one.attachment] }
    const html = renderToStaticMarkup(<EntryDialog entry={entry} parentId={null} allEntries={[entry]}
      currentSpace="personal" mode="simple" onSave={() => undefined} onClose={() => undefined} attachments={handlers} />)

    expect(html).toContain('添付ファイル')
    expect(html).toContain('ファイルを付ける')
    expect(html).toContain('in-edit.txt')
    expect(html).toContain('aria-label="in-edit.txtを外す"')
  })

  it('a new item says files can be attached once it is registered', () => {
    const html = renderToStaticMarkup(<EntryDialog parentId={null} allEntries={[]}
      currentSpace="personal" mode="simple" onSave={() => undefined} onClose={() => undefined} />)

    expect(html).toContain('添付ファイルは、登録した後にこの画面か詳細の欄で付けられます')
    expect(html).not.toContain('ファイルを付ける')
  })
})
