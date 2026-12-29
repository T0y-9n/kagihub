import { describe, expect, it } from 'vitest'
import { decryptVaultEnvelope, encryptVaultDocument, generateSpaceDek, mergeVaultDocuments, type VaultDocument } from '../core'
import {
  ATTACHMENT_BLOBS_SETTING, attachmentPool, createAttachment, type AttachmentBlob,
} from '../features/vault/attachments'
import type { VaultEntry } from '../features/vault/types'
import { documentFor, documentWithoutHistory, readLocalAttachment, restoreEntryView, viewEntriesFromDocument, type VaultSession } from './vaultPersistence'

const KDF = { name: 'argon2id' as const, salt: 'AAAAAAAAAAAAAAAAAAAAAA', userKekSalt: 'AAAAAAAAAAAAAAAAAAAAAA', memoryKiB: 19456, iterations: 2, parallelism: 1 }

/** Real file bytes: a recovery-code text the person would keep next to a login. */
function fileBytes(text: string): Uint8Array {
  return new TextEncoder().encode(text)
}

function emptyDocument(spaceId: string): VaultDocument {
  return {
    schemaVersion: 1, vaultId: `vault-${spaceId}`, spaceId, name: '個人保管庫',
    createdAt: '2026-12-01T00:00:00.000Z', updatedAt: '2026-12-01T00:00:00.000Z',
    entries: [], tombstones: [], changes: [], settings: { theme: 'dark' },
  }
}

function login(id: string, space: VaultEntry['space'] = 'personal'): VaultEntry {
  return {
    id, parentId: null, kind: 'login', title: `ログイン ${id}`, description: '', environment: 'cloud', ownerLabel: '',
    url: 'https://login.example.test/', fields: [{ id: `${id}-pw`, label: 'パスワード', purpose: 'password', value: 'pw', sensitive: true, autofill: true }],
    tags: [], favorite: false, updatedAt: '2026-12-01T00:00:00.000Z', space,
  }
}

async function attached(entry: VaultEntry, name: string, text: string) {
  const made = await createAttachment({ name, type: 'text/plain', bytes: fileBytes(text) })
  return { entry: { ...entry, attachments: [...(entry.attachments ?? []), made.attachment] }, blob: made.blob, attachment: made.attachment }
}

const blobsOf = (document: VaultDocument) => attachmentPool(document.settings).map((blob) => blob.id).sort()

describe('attachments inside the encrypted space document', () => {
  it('keeps the file content in the space document and the reference on the entry', async () => {
    const previous = emptyDocument('space-personal')
    const { entry, blob, attachment } = await attached(login('a'), 'recovery-codes.txt', 'code-1\ncode-2\n')

    const next = documentFor('personal', [entry], previous.spaceId, previous, { [ATTACHMENT_BLOBS_SETTING]: [blob] })

    expect(next.entries[0]!.attachments).toEqual([attachment])
    expect(blobsOf(next)).toEqual([attachment.sha256])
    // Other settings are untouched.
    expect(next.settings.theme).toBe('dark')
    // The view keeps the reference only, never the bytes.
    const view = viewEntriesFromDocument(next, 'personal')
    expect(view[0]!.attachments).toEqual([attachment])
    expect(JSON.stringify(view)).not.toContain(blob.data)
  })

  it('drops content no entry and no kept version refers to', async () => {
    const previous = emptyDocument('space-personal')
    const { blob } = await attached(login('a'), 'orphan.txt', 'nobody refers to me')

    const next = documentFor('personal', [login('a')], previous.spaceId, previous, { [ATTACHMENT_BLOBS_SETTING]: [blob] })

    expect(blobsOf(next)).toEqual([])
  })

  it('a removed attachment stays while history refers to it and comes back with the restored version', async () => {
    const first = emptyDocument('space-personal')
    const { entry, blob, attachment } = await attached(login('a'), 'license.pdf', '%PDF-1.7 generated')
    const withFile = documentFor('personal', [entry], first.spaceId, first, { [ATTACHMENT_BLOBS_SETTING]: [blob] })

    const current = viewEntriesFromDocument(withFile, 'personal')[0]!
    const removed = documentFor('personal', [{ ...current, attachments: [] }], first.spaceId, withFile)

    expect(removed.entries[0]!.attachments ?? []).toEqual([])
    expect(blobsOf(removed)).toEqual([attachment.sha256])
    const version = removed.entryVersions!.find((item) => item.entryId === 'a')!
    const restored = restoreEntryView(viewEntriesFromDocument(removed, 'personal')[0]!, version.snapshot)
    expect(restored.attachments).toEqual([attachment])
  })

  it('clearing history frees the content only old versions referred to', async () => {
    const first = emptyDocument('space-personal')
    const kept = await attached(login('a'), 'kept.txt', 'still attached')
    const gone = await attached(kept.entry, 'gone.txt', 'removed later')
    const withFiles = documentFor('personal', [gone.entry], first.spaceId, first, { [ATTACHMENT_BLOBS_SETTING]: [kept.blob, gone.blob] })
    const current = viewEntriesFromDocument(withFiles, 'personal')[0]!
    const removed = documentFor('personal', [{ ...current, attachments: [kept.attachment] }], first.spaceId, withFiles)
    expect(blobsOf(removed)).toEqual([kept.attachment.sha256, gone.attachment.sha256].sort())

    const cleared = documentWithoutHistory(removed, '2026-12-02T00:00:00.000Z')

    expect(blobsOf(cleared)).toEqual([kept.attachment.sha256])
  })

  it('keeps deleted attachment content inside the encrypted recovery window', async () => {
    const first = emptyDocument('space-personal')
    const { entry, blob } = await attached(login('a'), 'key.bin', 'secret key file')
    const withFile = documentFor('personal', [entry], first.spaceId, first, { [ATTACHMENT_BLOBS_SETTING]: [blob] })

    const deleted = documentFor('personal', [], first.spaceId, withFile)

    expect(blobsOf(deleted)).toEqual([entry.attachments![0]!.sha256])
  })

  it('the same content attached twice is stored once', async () => {
    const first = emptyDocument('space-personal')
    const one = await attached(login('a'), 'same.txt', 'identical bytes')
    const two = await attached(login('b'), 'copy-of-same.txt', 'identical bytes')

    const next = documentFor('personal', [one.entry, two.entry], first.spaceId, first, { [ATTACHMENT_BLOBS_SETTING]: [one.blob, two.blob] })

    expect(blobsOf(next)).toEqual([one.attachment.sha256])
  })

  it('reads the exact bytes back through real AES-GCM encryption and refuses altered content', async () => {
    const first = emptyDocument('space-personal')
    const text = 'backup codes: 1111-2222 3333-4444'
    const { entry, blob, attachment } = await attached(login('a'), 'codes.txt', text)
    const document = documentFor('personal', [entry], first.spaceId, first, { [ATTACHMENT_BLOBS_SETTING]: [blob] })
    const dek = generateSpaceDek()
    const envelope = await encryptVaultDocument(document, dek, [], KDF)
    // The file content never appears in the stored envelope.
    expect(JSON.stringify(envelope)).not.toContain(blob.data)
    const session = { personal: { dek, envelope, revision: 1 }, shared: { dek, envelope, revision: 1 } } as unknown as VaultSession

    const bytes = await readLocalAttachment('personal', attachment, session)

    expect(new TextDecoder().decode(bytes)).toBe(text)

    const tampered: AttachmentBlob = { id: blob.id, data: (await createAttachment({ name: 'x', type: 'text/plain', bytes: fileBytes('other') })).blob.data }
    const altered = { ...document, settings: { ...document.settings, [ATTACHMENT_BLOBS_SETTING]: [tampered] } }
    const alteredEnvelope = await encryptVaultDocument(altered, dek, [], KDF)
    const alteredSession = { ...session, personal: { dek, envelope: alteredEnvelope, revision: 2 } } as unknown as VaultSession
    await expect(readLocalAttachment('personal', attachment, alteredSession)).rejects.toThrow(/壊れ/)
    expect((await decryptVaultEnvelope(envelope, dek)).settings[ATTACHMENT_BLOBS_SETTING]).toEqual([blob])
  })

  it('a moved entry takes its content to the other space when that space is offered the content', async () => {
    const personal = emptyDocument('space-personal')
    const shared = emptyDocument('space-shared')
    const { entry, blob, attachment } = await attached(login('a'), 'contract.pdf', '%PDF contract')
    const personalWithFile = documentFor('personal', [entry], personal.spaceId, personal, { [ATTACHMENT_BLOBS_SETTING]: [blob] })

    const moved = { ...viewEntriesFromDocument(personalWithFile, 'personal')[0]!, space: 'shared' as const }
    const sharedAfter = documentFor('shared', [moved], shared.spaceId, shared, { [ATTACHMENT_BLOBS_SETTING]: attachmentPool(personalWithFile.settings) })
    const personalAfter = documentFor('personal', [moved], personal.spaceId, personalWithFile)

    expect(sharedAfter.entries[0]!.attachments).toEqual([attachment])
    expect(blobsOf(sharedAfter)).toEqual([attachment.sha256])
    expect(blobsOf(personalAfter)).toEqual([])
  })
})

describe('attachments across devices', () => {
  it('two devices adding different files to the same entry keep both files and both contents', async () => {
    const empty = emptyDocument('space-personal')
    const base = documentFor('personal', [login('a')], empty.spaceId, empty)
    const baseView = viewEntriesFromDocument(base, 'personal')[0]!
    const left = await attached(baseView, 'left.txt', 'from the desktop')
    const right = await attached(baseView, 'right.txt', 'from the phone')
    const local = documentFor('personal', [left.entry], empty.spaceId, base, { [ATTACHMENT_BLOBS_SETTING]: [left.blob] })
    const remote = documentFor('personal', [right.entry], empty.spaceId, base, { [ATTACHMENT_BLOBS_SETTING]: [right.blob] })

    const merged = mergeVaultDocuments(base, local, remote)

    expect(merged.hasConflicts).toBe(false)
    expect(merged.document.entries[0]!.attachments?.map((item) => item.name).sort()).toEqual(['left.txt', 'right.txt'])
    expect(blobsOf(merged.document)).toEqual([left.attachment.sha256, right.attachment.sha256].sort())
  })

  it('removing a file on one device and editing the title on the other keeps the removal', async () => {
    const empty = emptyDocument('space-personal')
    const made = await attached(login('a'), 'old.txt', 'to be removed')
    const base = documentFor('personal', [made.entry], empty.spaceId, empty, { [ATTACHMENT_BLOBS_SETTING]: [made.blob] })
    const view = viewEntriesFromDocument(base, 'personal')[0]!
    const local = documentFor('personal', [{ ...view, attachments: [] }], empty.spaceId, base)
    const remote = documentFor('personal', [{ ...view, title: '名前を直した' }], empty.spaceId, base)

    const merged = mergeVaultDocuments(base, local, remote)

    expect(merged.hasConflicts).toBe(false)
    expect(merged.document.entries[0]!.title).toBe('名前を直した')
    expect(merged.document.entries[0]!.attachments ?? []).toEqual([])
  })
})
