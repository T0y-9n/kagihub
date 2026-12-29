import { describe, expect, it } from 'vitest'
import { projectSearchMetadata } from '../../core'
import { buildExtensionCredentials } from '../../integrations/browserExtension'
import { candidatesForPending } from '../../integrations/desktopAppHandoff'
import {
  ATTACHMENT_MAX_FILE_BYTES, ATTACHMENT_MAX_SPACE_BYTES, assertSpaceRoom, attachmentBytes, attachmentPoolBytes,
  createAttachment, formatAttachmentSize,
} from './attachments'
import { draftToEntry } from './entryDraft'
import { duplicateEntry } from './entryDuplicate'
import type { EntryDraft, VaultEntry } from './types'

const hex = (bytes: ArrayBuffer) => Array.from(new Uint8Array(bytes), (byte) => byte.toString(16).padStart(2, '0')).join('')
const SECRET_NAME = `recovery-${crypto.randomUUID()}.txt`

function login(): VaultEntry {
  return {
    id: 'login-1', parentId: null, kind: 'login', title: 'Example', description: '', environment: 'cloud', ownerLabel: '',
    url: 'https://example.test/login',
    fields: [
      { id: 'u', label: 'ログインID', purpose: 'username', value: 'taro', sensitive: false, autofill: true },
      { id: 'p', label: 'パスワード', purpose: 'password', value: 'pw-1', sensitive: true, autofill: true },
    ],
    tags: [], favorite: false, updatedAt: '2026-12-01T00:00:00.000Z', space: 'personal',
  }
}

describe('createAttachment', () => {
  it('keeps the file name, type, size and the SHA-256 of the real bytes', async () => {
    const bytes = new TextEncoder().encode('code-1\ncode-2\n')

    const { attachment, blob } = await createAttachment({ name: 'C:\\Users\\someone\\Desktop\\codes.txt', type: 'text/plain', bytes })

    expect(attachment).toMatchObject({ name: 'codes.txt', type: 'text/plain', size: bytes.byteLength })
    expect(attachment.sha256).toBe(hex(await crypto.subtle.digest('SHA-256', bytes)))
    expect(blob.id).toBe(attachment.sha256)
    expect(attachment.id).not.toBe(attachment.sha256)
    expect(Date.parse(attachment.addedAt)).not.toBeNaN()
  })

  it('refuses a file over the per-file limit and says the limit', async () => {
    const bytes = new Uint8Array(ATTACHMENT_MAX_FILE_BYTES + 1)

    await expect(createAttachment({ name: 'big.bin', type: '', bytes })).rejects.toThrow(/4 MB/)
  })

  it('cleans a name that carries control characters and an odd type', async () => {
    const { attachment } = await createAttachment({ name: 'a\u0000b\nc.txt', type: 'not a type', bytes: new Uint8Array([1]) })

    expect(attachment.name).toBe('abc.txt')
    expect(attachment.type).toBe('application/octet-stream')
  })

  it('gives back the same bytes and rejects content whose hash does not match', async () => {
    const bytes = new TextEncoder().encode('real file content')
    const { attachment, blob } = await createAttachment({ name: 'f.txt', type: 'text/plain', bytes })
    const other = await createAttachment({ name: 'g.txt', type: 'text/plain', bytes: new TextEncoder().encode('different') })

    expect(await attachmentBytes([blob], attachment)).toEqual(bytes)
    await expect(attachmentBytes([{ id: blob.id, data: other.blob.data }], attachment)).rejects.toThrow(/壊れ/)
    await expect(attachmentBytes([], attachment)).rejects.toThrow(/見つかりません/)
  })
})

describe('space room', () => {
  it('counts the decoded size of every stored file and refuses what would pass the space limit', async () => {
    const three = await createAttachment({ name: 'a', type: '', bytes: new Uint8Array(3 * 1024 * 1024) })

    expect(attachmentPoolBytes([three.blob])).toBe(3 * 1024 * 1024)
    expect(() => assertSpaceRoom([three.blob], 512 * 1024)).not.toThrow()
    expect(() => assertSpaceRoom([three.blob], 2 * 1024 * 1024)).toThrow(/履歴/)
    expect(ATTACHMENT_MAX_SPACE_BYTES).toBe(4 * 1024 * 1024)
  })

  it('writes sizes for people', () => {
    expect(formatAttachmentSize(900)).toBe('900 B')
    expect(formatAttachmentSize(2048)).toBe('2.0 KB')
    expect(formatAttachmentSize(3 * 1024 * 1024)).toBe('3.0 MB')
  })
})

describe('editing, duplicating and outside paths', () => {
  it('editing a login keeps its attachments', async () => {
    const { attachment } = await createAttachment({ name: 'codes.txt', type: 'text/plain', bytes: new Uint8Array([1, 2]) })
    const previous = { ...login(), attachments: [attachment] }
    const draft: EntryDraft = {
      id: previous.id, parentId: null, kind: 'login', title: '名前を直した', url: previous.url, username: 'taro', password: 'pw-2',
      description: '', environment: 'cloud', ownerLabel: '', tags: '', favorite: false, space: 'personal',
    }

    expect(draftToEntry(draft, previous).attachments).toEqual([attachment])
  })

  it('a card keeps its attachments when edited too', async () => {
    const { attachment } = await createAttachment({ name: 'card-scan.png', type: 'image/png', bytes: new Uint8Array([1]) })
    const card = draftToEntry({ kind: 'card', title: 'カード', url: '', username: '', password: '', parentId: null, description: '',
      environment: 'other', ownerLabel: '', tags: '', favorite: false, space: 'personal', itemValues: { 'card-holder': 'TARO' } })
    const previous = { ...card, attachments: [attachment] }

    const edited = draftToEntry({ id: card.id, kind: 'card', title: 'カード', url: '', username: '', password: '', parentId: null,
      description: 'メモ', environment: 'other', ownerLabel: '', tags: '', favorite: false, space: 'personal', itemValues: { 'card-holder': 'TARO' } }, previous)

    expect(edited.attachments).toEqual([attachment])
  })

  it('a duplicate does not carry the files of the original account', async () => {
    const { attachment } = await createAttachment({ name: 'codes.txt', type: 'text/plain', bytes: new Uint8Array([1]) })

    const copy = duplicateEntry({ ...login(), attachments: [attachment] })

    expect(copy.attachments).toBeUndefined()
  })

  it('the browser extension, its search metadata and app handoff never see an attachment name', async () => {
    const { attachment } = await createAttachment({ name: SECRET_NAME, type: 'text/plain', bytes: new Uint8Array([7]) })
    // The title names the app, so app_unlock really offers this item (a candidate list of 0 would test nothing).
    const entries = [{ ...login(), title: 'Mail-Thunder', attachments: [attachment] }]

    const extension = JSON.stringify(buildExtensionCredentials(entries))
    const metadata = JSON.stringify(projectSearchMetadata({ kind: 'login', title: 'Example', urls: [{ id: 'r', url: 'https://example.test/login', mode: 'exact' }] }))
    // app_unlock builds its hints from field labels and values: the widest path an attachment name could leak into.
    const pending = candidatesForPending(entries, {
      handoffId: 'a'.repeat(43), appId: 'mail-thunder', displayName: 'Mail-Thunder', requestId: 'request-1',
      purpose: 'app_unlock', expiresAt: Date.now() + 10_000, match: { email: '', hosts: [], profileHint: '' },
    })
    expect(pending?.candidates.length).toBeGreaterThan(0)
    const handoff = JSON.stringify(pending)

    for (const text of [extension, metadata, handoff]) {
      expect(text).not.toContain(SECRET_NAME)
      expect(text).not.toContain(attachment.sha256)
    }
  })
})
