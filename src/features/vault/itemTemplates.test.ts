import { describe, expect, it } from 'vitest'
import { decryptVaultEnvelope, encryptVaultDocument, generateSpaceDek, mergeSettings } from '../../core'
import { documentFor, readLocalItemTemplateRecords, viewEntriesFromDocument, type VaultSession } from '../../storage/vaultPersistence'
import { buildOutline } from './organize'
import { draftToEntry } from './entryDraft'
import {
  activeItemTemplates,
  deleteItemTemplate,
  itemTemplateSettings,
  itemTemplateSnapshotForSession,
  itemTemplateSpaceSettings,
  mergeItemTemplateRecords,
  parseItemTemplateRecords,
  templateFieldsFor,
  templateInputFromEntry,
  upsertItemTemplate,
} from './itemTemplates'
import type { EntryDraft } from './types'

const FIRST_AT = '2026-12-02T05:30:00.000Z'
const SECOND_AT = '2026-12-02T05:31:00.000Z'
const KDF = { name: 'argon2id' as const, salt: 'template-salt', userKekSalt: 'template-user-salt', memoryKiB: 8, iterations: 1, parallelism: 1 }

function createPortalTemplate() {
  return upsertItemTemplate([], {
    id: crypto.randomUUID(),
    name: '取引先ポータル',
    icon: 'building',
    baseKind: 'login',
    fields: [
      { id: crypto.randomUUID(), label: '事業所番号', type: 'number', sensitive: false, autofill: true },
      { id: crypto.randomUUID(), label: '担当者', type: 'text', sensitive: false, autofill: true },
      { id: crypto.randomUUID(), label: '連絡用の鍵', type: 'secret', sensitive: true, autofill: false },
    ],
  }, FIRST_AT)
}

function createEntryFromTemplate() {
  const records = createPortalTemplate()
  const template = activeItemTemplates(records)[0]!
  const password = crypto.randomUUID()
  const draft: EntryDraft = {
    kind: template.baseKind,
    templateId: template.id,
    title: '取引先ポータルの登録',
    url: 'https://portal.example.test/sign-in',
    username: '',
    password,
    parentId: null,
    additionalFields: templateFieldsFor(template),
    description: '',
    environment: 'customer',
    ownerLabel: '',
    tags: '',
    favorite: false,
    space: 'personal',
  }
  return { records, template, entry: draftToEntry(draft) }
}

describe('自分で作る項目の型', () => {
  it('型の欄順・伏せる指定・自動入力指定で新しい項目を作る', () => {
    const { template, entry } = createEntryFromTemplate()

    expect(entry.kind).toBe('login')
    expect(entry.templateId).toBe(template.id)
    expect(entry.fields.slice(2).map(field => [field.label, field.value, field.sensitive, field.autofill, field.templateFieldType])).toEqual([
      ['事業所番号', '', false, true, 'number'],
      ['担当者', '', false, true, 'text'],
      ['連絡用の鍵', '', true, false, 'secret'],
    ])
  })

  it('秘密のメモを基にした型でも欄の種類と自動入力指定を保つ', () => {
    const template = upsertItemTemplate([], {
      id: crypto.randomUUID(), name: '事業所台帳', icon: 'note', baseKind: 'note',
      fields: [{ id: crypto.randomUUID(), label: '更新日', type: 'date', sensitive: false, autofill: true }],
    }, FIRST_AT)[0]!
    const password = ''
    const entry = draftToEntry({
      kind: 'note', templateId: template.id, title: '事業所台帳', url: '', username: '', password, parentId: null,
      additionalFields: templateFieldsFor(template), description: '', environment: 'other', ownerLabel: '', tags: '', favorite: false, space: 'personal',
    })

    expect(entry.fields.find(field => field.label === '更新日')).toMatchObject({ templateFieldType: 'date', autofill: true })
  })

  it('実の暗号の文書で型を消しても、その型から作った項目を残す', async () => {
    const { records, template, entry } = createEntryFromTemplate()
    const before = documentFor('personal', [entry], crypto.randomUUID(), undefined, itemTemplateSettings(records))
    const removed = deleteItemTemplate(records, template.id, SECOND_AT)
    const after = documentFor('personal', [entry], before.spaceId, before, itemTemplateSettings(removed))
    const dek = generateSpaceDek()
    const envelope = await encryptVaultDocument(after, dek, [], KDF)
    const reopened = await decryptVaultEnvelope(envelope, dek)

    expect(activeItemTemplates(parseItemTemplateRecords(reopened.settings))).toEqual([])
    const reopenedEntry = viewEntriesFromDocument(reopened, 'personal')[0]!
    expect(reopenedEntry.id).toBe(entry.id)
    expect(reopenedEntry.templateId).toBe(template.id)
    expect(reopenedEntry.fields.slice(2).map(field => field.label)).toEqual(['事業所番号', '担当者', '連絡用の鍵'])
  })

  it('項目から型を作るときは欄名と種類だけを取り、値を取らない', () => {
    const { entry } = createEntryFromTemplate()
    const values = entry.fields.map(() => crypto.randomUUID())
    const used = { ...entry, fields: entry.fields.map((field, index) => ({ ...field, value: values[index]! })) }
    const input = templateInputFromEntry(used)
    const serialized = JSON.stringify(input)

    expect(input.fields.map(field => [field.label, field.type])).toEqual([
      ['事業所番号', 'number'], ['担当者', 'text'], ['連絡用の鍵', 'secret'],
    ])
    for (const value of values) expect(serialized).not.toContain(value)
  })

  it('共有の型は共有の暗号文書だけに入る', async () => {
    const records = createPortalTemplate()
    const shared = documentFor('shared', [], crypto.randomUUID(), undefined, itemTemplateSettings(records))
    const personal = documentFor('personal', [], crypto.randomUUID())
    const sharedDek = generateSpaceDek()
    const personalDek = generateSpaceDek()
    const sharedReopened = await decryptVaultEnvelope(await encryptVaultDocument(shared, sharedDek, [], KDF), sharedDek)
    const personalReopened = await decryptVaultEnvelope(await encryptVaultDocument(personal, personalDek, [], KDF), personalDek)

    expect(activeItemTemplates(parseItemTemplateRecords(sharedReopened.settings)).map(template => template.name)).toEqual(['取引先ポータル'])
    expect(activeItemTemplates(parseItemTemplateRecords(personalReopened.settings))).toEqual([])
  })

  it('型の保存設定を選んだ空間だけに渡す', () => {
    const records = createPortalTemplate()

    expect(itemTemplateSpaceSettings('shared', records)).toEqual({ shared: itemTemplateSettings(records) })
    expect(itemTemplateSpaceSettings('personal', records)).toEqual({ personal: itemTemplateSettings(records) })
  })

  it('解錠中の実セッションから指定した空間の型だけを読む', async () => {
    const records = createPortalTemplate()
    const sharedDocument = documentFor('shared', [], crypto.randomUUID(), undefined, itemTemplateSettings(records))
    const personalDocument = documentFor('personal', [], crypto.randomUUID())
    const sharedDek = generateSpaceDek()
    const personalDek = generateSpaceDek()
    const session: VaultSession = {
      identity: { organizationId: crypto.randomUUID(), userId: crypto.randomUUID(), ownerUserId: crypto.randomUUID(), role: 'owner',
        spaceIds: { shared: sharedDocument.spaceId, personal: personalDocument.spaceId } },
      shared: { dek: sharedDek, envelope: await encryptVaultDocument(sharedDocument, sharedDek, [], KDF), revision: 1 },
      personal: { dek: personalDek, envelope: await encryptVaultDocument(personalDocument, personalDek, [], KDF), revision: 1 },
    }

    const snapshot = {
      shared: await readLocalItemTemplateRecords('shared', session),
      personal: await readLocalItemTemplateRecords('personal', session),
    }
    expect(snapshot.shared.map(template => template.name)).toEqual(['取引先ポータル'])
    expect(snapshot.personal).toEqual([])
    expect(itemTemplateSnapshotForSession(session, session, snapshot)).toBe(snapshot)
    expect(itemTemplateSnapshotForSession(session, null, snapshot)).toBeUndefined()
  })

  it('型が無い古い金庫をそのまま開く', async () => {
    const legacy = documentFor('personal', [], crypto.randomUUID())
    const dek = generateSpaceDek()
    const reopened = await decryptVaultEnvelope(await encryptVaultDocument(legacy, dek, [], KDF), dek)

    expect(parseItemTemplateRecords(reopened.settings)).toEqual([])
  })

  it('同期の合わせで、型を消した記録を復活させない', () => {
    const records = createPortalTemplate()
    const removed = deleteItemTemplate(records, records[0]!.id, SECOND_AT)
    const merged = mergeSettings(itemTemplateSettings(removed), itemTemplateSettings(records))

    expect(activeItemTemplates(parseItemTemplateRecords(merged))).toEqual([])
  })

  it('管理小窓を開いた後に届いた別の型を保存時に落とさない', () => {
    const current = createPortalTemplate()
    const proposed = upsertItemTemplate([], {
      id: crypto.randomUUID(), name: '介護保険の事業所', icon: 'heart', baseKind: 'note', fields: [],
    }, SECOND_AT)

    expect(activeItemTemplates(mergeItemTemplateRecords(itemTemplateSettings(current), proposed)).map(record => record.name)).toEqual([
      '取引先ポータル', '介護保険の事業所',
    ])
  })

  it('AI 向けの項目の概要に型の欄の値を入れない', () => {
    const { entry } = createEntryFromTemplate()
    const hiddenValue = crypto.randomUUID()
    const used = { ...entry, fields: entry.fields.map((field, index) => index === 4 ? { ...field, value: hiddenValue } : field) }
    const outline = buildOutline([used], 'personal', SECOND_AT)

    expect(JSON.stringify(outline)).toContain(entry.title)
    expect(JSON.stringify(outline)).toContain(entry.url)
    expect(JSON.stringify(outline)).not.toContain(hiddenValue)
  })
})
