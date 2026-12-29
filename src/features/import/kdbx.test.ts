import { DOMParser, XMLSerializer } from '@xmldom/xmldom'
import { describe, expect, it } from 'vitest'
import { applyKeePassImport, planKeePassImport, type KeePassDocument } from './keepass'
import { parseKeePassKdbx } from './keepass-kdbx'
import type { VaultEntry } from '../vault/types'
import { ATTACHMENT_MAX_FILE_BYTES, attachmentBytes } from '../vault/attachments'
import { draftToEntry } from '../vault/entryDraft'
import { itemFieldValue } from '../vault/itemKinds'

describe('KeePass KDBX import', () => {
  it('imports real AutoType associations as desktop window rules', async () => {
    if (!globalThis.DOMParser) Object.assign(globalThis, { DOMParser, XMLSerializer })
    const { Kdbx, Credentials, ProtectedValue } = await import('kdbxweb')
    const unlock = `generated-${crypto.randomUUID()}`
    const credentials = new Credentials(ProtectedValue.fromString(unlock))
    const database = Kdbx.create(credentials, 'AutoType database')
    const group = database.createGroup(database.getDefaultGroup(), 'Desktop')
    const source = database.createEntry(group)
    source.fields.set('Title', 'Ledger entry')
    source.fields.set('UserName', 'ledger-user')
    source.fields.set('Password', ProtectedValue.fromString('ledger-key'))
    source.autoType.items = [{ window: '*Ledger [West]*', keystrokeSequence: '{USERNAME}{TAB}{PASSWORD}{ENTER}' }]
    const data = await database.save()

    const document = await parseKeePassKdbx(data, unlock)
    const imported = applyKeePassImport(planKeePassImport(document, [], { space: 'personal' }), [], { space: 'personal', conflict: 'skip' })
      .entries.find(entry => entry.title === 'Ledger entry')!

    expect(imported.autoTypeRules).toEqual([expect.objectContaining({
      windowTitle: '*Ledger [West]*',
      sequence: '{USERNAME}{TAB}{PASSWORD}{ENTER}',
      enabled: true,
    })])
  })

  it('reads an encrypted database with the supplied password and preserves nested credential fields', async () => {
    const password = `generated-${crypto.randomUUID()}`
    const encryptedFile = await createGeneratedKdbx(password)

    const document = await parseKeePassKdbx(encryptedFile, password)

    expect(document.format).toBe('kdbx')
    expect(document.databaseName).toBe('Generated test database')
    expect(document.groups).toContainEqual({ path: ['Generated group'], inRecycleBin: false })
    expect(document.entries).toEqual([expect.objectContaining({
      title: 'Generated login',
      username: 'generated-user',
      password: 'generated-secret',
      url: 'https://generated.example.test/login',
      groupPath: ['Generated group'],
    })])
    expect(JSON.stringify(document)).not.toContain(password)
  })

  it('rejects an incorrect database password without echoing it in the error', async () => {
    const encryptedFile = await createGeneratedKdbx(`generated-${crypto.randomUUID()}`)
    const wrongPassword = `wrong-${crypto.randomUUID()}`

    const error = await parseKeePassKdbx(encryptedFile, wrongPassword).then(() => undefined, (reason: unknown) => reason)

    expect(error).toBeInstanceOf(Error)
    expect(String(error)).not.toContain(wrongPassword)
  })

  it('deduplicates an identical credential from another database and retains both source names', () => {
    const existing = existingCredential('generated-secret')
    const document = importDocument('generated-secret', 'Generated login', 'pc-two.kdbx')
    const plan = planKeePassImport(document, [existing], { space: 'personal' })

    expect(plan.rows[0]).toMatchObject({ conflictWith: existing, identical: true })
    const result = applyKeePassImport(plan, [existing], { space: 'personal', conflict: 'skip' })

    expect(result.entries).toHaveLength(1)
    expect(result.entries[0].tags).toEqual(expect.arrayContaining(['取込元:pc-one.kdbx', '取込元:pc-two.kdbx']))
  })

  it('keeps different passwords for the same site and login ID as a user-selectable conflict', () => {
    const existing = existingCredential('old-generated-secret')
    const document = importDocument('generated-secret', 'Renamed login', 'pc-two.kdbx')
    const plan = planKeePassImport(document, [existing], { space: 'personal' })

    expect(plan.rows[0]).toMatchObject({ conflictWith: existing, identical: false })
    const result = applyKeePassImport(plan, [existing], { space: 'personal', conflict: 'keep-both' })

    expect(result.entries).toHaveLength(2)
    expect(result.entries.map((entry) => entry.fields.find((field) => field.purpose === 'password')?.value)).toEqual(['old-generated-secret', 'generated-secret'])
  })

  it('keeps an existing server kind and all of its fields while importing a real encrypted database', async () => {
    const secret = crypto.randomUUID()
    const existing = draftToEntry({ kind: 'server', title: '試験DB', url: '', username: '', password: crypto.randomUUID(), parentId: null,
      description: '', environment: 'other', ownerLabel: '', tags: '', favorite: false, space: 'personal',
      itemValues: { 'server-type': 'PostgreSQL', 'server-host': 'db.internal.test', 'server-port': '5432', 'server-database': 'vault', 'server-username': 'operator', 'server-password': secret } })
    const databaseSecret = `generated-${crypto.randomUUID()}`
    const document = await parseKeePassKdbx(await createGeneratedKdbx(databaseSecret), databaseSecret)
    const result = applyKeePassImport(planKeePassImport(document, [existing], { space: 'personal' }), [existing], { space: 'personal', conflict: 'skip' })
    const kept = result.entries.find(entry => entry.id === existing.id)!
    expect(kept.kind).toBe('server')
    expect(kept.fields).toEqual(existing.fields)
    expect(itemFieldValue(kept, 'server-password')).toBe(secret)
  })
})

describe('KeePass KDBX attachments', () => {
  it('imports the attached files with their exact bytes into the item and the space content', async () => {
    const password = `generated-${crypto.randomUUID()}`
    const codes = new TextEncoder().encode('backup-1\nbackup-2\n')
    const scan = Uint8Array.from({ length: 4096 }, (_, index) => index % 251)
    const encryptedFile = await createGeneratedKdbx(password, { 'backup-codes.txt': codes, 'scan.png': scan })

    const document = await parseKeePassKdbx(encryptedFile, password)
    const plan = planKeePassImport(document, [], { space: 'personal' })
    const result = applyKeePassImport(plan, [], { space: 'personal', conflict: 'skip' })

    expect(plan.stats).toMatchObject({ attachmentsImported: 2, attachmentsSkipped: 0, attachmentNames: [] })
    const imported = result.entries.find((entry) => entry.kind === 'login')!
    expect(imported.attachments?.map((item) => item.name).sort()).toEqual(['backup-codes.txt', 'scan.png'])
    expect(imported.description).not.toContain('未取込')
    for (const attachment of imported.attachments!) {
      const bytes = await attachmentBytes(result.attachmentBlobs, attachment)
      expect(bytes).toEqual(attachment.name === 'scan.png' ? scan : codes)
    }
  })

  it('leaves a file over the per-file limit out and names it in the plan and the item note', async () => {
    const password = `generated-${crypto.randomUUID()}`
    const encryptedFile = await createGeneratedKdbx(password, {
      'huge-video.mp4': new Uint8Array(ATTACHMENT_MAX_FILE_BYTES + 1), 'small.txt': new TextEncoder().encode('small'),
    })

    const document = await parseKeePassKdbx(encryptedFile, password)
    const plan = planKeePassImport(document, [], { space: 'personal' })
    const result = applyKeePassImport(plan, [], { space: 'personal', conflict: 'skip' })

    expect(plan.stats).toMatchObject({ attachmentsImported: 1, attachmentsSkipped: 1 })
    expect(plan.stats.attachmentNames).toEqual(['Generated group / Generated login: huge-video.mp4'])
    const imported = result.entries.find((entry) => entry.kind === 'login')!
    expect(imported.attachments?.map((item) => item.name)).toEqual(['small.txt'])
    expect(imported.description).toContain('huge-video.mp4')
  })

  it('stops taking files once the space has no room left', async () => {
    const password = `generated-${crypto.randomUUID()}`
    const encryptedFile = await createGeneratedKdbx(password, { 'a.bin': new Uint8Array(3000).fill(1), 'b.bin': new Uint8Array(3000).fill(2) })

    const document = await parseKeePassKdbx(encryptedFile, password)
    const plan = planKeePassImport(document, [], { space: 'personal', attachmentRoomBytes: 4000 })

    expect(plan.stats).toMatchObject({ attachmentsImported: 1, attachmentsSkipped: 1 })
    expect(applyKeePassImport(plan, [], { space: 'personal', conflict: 'skip' }).attachmentBlobs).toHaveLength(1)
  })
})

async function createGeneratedKdbx(password: string, attachments: Record<string, Uint8Array> = {}): Promise<ArrayBuffer> {
  // Node supplies Web Crypto but needs a real XML parser to write the test database.
  if (!globalThis.DOMParser) Object.assign(globalThis, { DOMParser, XMLSerializer })
  const { Kdbx, Credentials, ProtectedValue } = await import('kdbxweb')
  const credentials = new Credentials(ProtectedValue.fromString(password))
  const database = Kdbx.create(credentials, 'Generated test database')
  const group = database.createGroup(database.getDefaultGroup(), 'Generated group')
  const entry = database.createEntry(group)
  entry.fields.set('Title', ProtectedValue.fromString('Generated login'))
  entry.fields.set('UserName', ProtectedValue.fromString('generated-user'))
  entry.fields.set('Password', ProtectedValue.fromString('generated-secret'))
  entry.fields.set('URL', ProtectedValue.fromString('https://generated.example.test/login'))
  for (const [name, bytes] of Object.entries(attachments)) {
    entry.binaries.set(name, await database.createBinary(Uint8Array.from(bytes).buffer))
  }
  return database.save()
}

function importDocument(password: string, title: string, sourceName: string): KeePassDocument {
  return {
    format: 'kdbx', databaseName: 'Generated test database', sourceName, groups: [], entries: [{
      uuid: crypto.randomUUID(), groupPath: [], title, username: 'generated-user', password,
      url: 'https://generated.example.test/login', extraUrls: [], notes: '', otp: '', custom: [], tags: [],
      historyCount: 0, attachments: [], inRecycleBin: false,
    }],
  }
}

function existingCredential(password: string): VaultEntry {
  return {
    id: 'generated-existing', parentId: null, kind: 'login', title: 'Original title', description: '', environment: 'other', ownerLabel: '',
    url: 'https://generated.example.test/', fields: [
      { id: 'generated-user-field', label: 'ログインID', purpose: 'username', value: 'generated-user', sensitive: false, autofill: true },
      { id: 'generated-password-field', label: 'パスワード', purpose: 'password', value: password, sensitive: true, autofill: true },
    ], tags: ['KeePass取込', '取込元:pc-one.kdbx'], favorite: false, updatedAt: '2026-11-22T00:00:00.000Z', space: 'personal',
  }
}
