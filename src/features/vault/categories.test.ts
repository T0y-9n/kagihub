import { expect, it } from 'vitest'
import { decryptVaultEnvelope, deriveUserKek, encryptVaultDocument, generateSpaceDek, wrapSpaceKey } from '../../core/crypto'
import { documentFor, viewEntriesFromDocument } from '../../storage/vaultPersistence'
import { draftToEntry } from './entryDraft'
import { applyChanges, reviewChanges } from './organize'
import { planCategories, applyCategoryChoices, suggestCategory, suggestedFolder, referenceEntries } from './categories'

function login() {
  return draftToEntry({ kind: 'login', title: '青空 勤怠', url: 'https://example.test/', parentId: null,
    username: crypto.randomUUID(), password: crypto.randomUUID(), tags: '', description: '', environment: 'other',
    ownerLabel: '', favorite: false, space: 'personal' })
}

function legacyRoots() {
  return ['桃園', '桜野'].map(title => ({
    ...login(), id: crypto.randomUUID(), kind: 'group' as const, title, categoryKey: title, fields: [],
  }))
}

it('limits organization candidates to folders registered in this vault', () => {
  const entry = login()
  const registered = { ...legacyRoots()[0], title: '経理部', categoryKey: undefined }
  const otherVault = { ...legacyRoots()[1], space: 'shared' as const }
  const entries = [entry, registered, otherVault]
  const plan = planCategories(entries, 'personal')
  expect(plan.owners.map(owner => owner.title)).toEqual(['個人', '未分類', '経理部'])
  expect(applyCategoryChoices(entries, 'personal', plan, [{ entryId: entry.id, folderId: registered.id }])
    .find(row => row.id === entry.id)?.parentId).toBe(registered.id)
})

it('previews the approved owner tree without writing to the vault or revealing login values', () => {
  const entry = login()
  const entries = [entry, ...legacyRoots()]
  const plan = planCategories(entries, 'personal')
  expect(planCategories(entries, 'personal')).toEqual(plan)
  expect(plan.owners.map(owner => owner.title)).toEqual(['個人', '桃園', '桜野', '未分類'])
  expect(plan.owners[0].categories.map(category => category.title)).toEqual(['銀行・お金', 'メール', '買い物', 'ゲーム・Steam', 'SNS・動画', '役所・公共', '開発'])
  expect(plan.owners[1].categories.map(category => category.title)).toEqual(['銀行・お金', 'メール', '業務のシステム', '役所・公共'])
  expect(suggestCategory(entry.title, entry.url)).toBe('業務のシステム')
  expect(entry.parentId).toBeNull()
  for (const field of entry.fields) expect(JSON.stringify(plan).includes(field.value)).toBe(false)
  expect(applyCategoryChoices(entries, 'personal', plan, [])).toEqual(entries)
})

it('stores one login and resolves the other company reference after reopening the encrypted document', async () => {
  const entry = login()
  const entries = [entry, ...legacyRoots()]
  const plan = planCategories(entries, 'personal')
  const main = plan.owners[1].categories[2]
  const other = plan.owners[2].categories[2]
  const choices = [{ entryId: entry.id, folderId: main.id, referenceId: other.id }]
  const next = applyCategoryChoices(entries, 'personal', plan, choices)
  const doc = documentFor('personal', next, crypto.randomUUID())
  const key = generateSpaceDek()
  const kek = await deriveUserKek(crypto.randomUUID(), generateSpaceDek(), { memoryKiB: 19 * 1024, iterations: 2 })
  const wrapped = await wrapSpaceKey(key, kek.key, 'user', crypto.randomUUID(), doc.vaultId)
  const restored = viewEntriesFromDocument(await decryptVaultEnvelope(await encryptVaultDocument(doc, key, [wrapped], kek.kdf), key), 'personal')
  expect(restored.filter(row => row.kind === 'login')).toHaveLength(1)
  expect(restored.find(row => row.id === entry.id)?.parentId).toBe(main.id)
  expect(referenceEntries(restored, other.id).map(row => row.id)).toEqual([entry.id])
  const source = restored.find(row => row.id === entry.id)!
  const relocatedLogin = draftToEntry({ ...source, username: crypto.randomUUID(), password: crypto.randomUUID(), tags: '',
    parentId: plan.owners[1].categories[0].id }, source)
  expect(referenceEntries(restored.map(row => row.id === entry.id ? relocatedLogin : row), other.id).map(row => row.id)).toEqual([entry.id])
  const renamed = restored.map(row => row.id === other.id ? { ...row, title: '社内業務' } : row)
  expect(planCategories(renamed, 'personal').owners[2].categories.find(row => row.id === other.id)?.title).toBe('社内業務')
  expect(referenceEntries(renamed, other.id)).toHaveLength(1)
  const custom = { ...renamed.find(row => row.id === other.id)!, id: crypto.randomUUID(), categoryKey: undefined, title: '人事' }
  const moved = [...renamed.map(row => row.id === other.id ? { ...row, parentId: plan.owners[1].id } : row), custom]
  const revised = planCategories(moved, 'personal')
  expect(revised.owners[1].categories.some(row => row.id === other.id && row.title === '社内業務')).toBe(true)
  expect(revised.owners[2].categories.some(row => row.id === custom.id && row.title === '人事')).toBe(true)
  expect(revised.owners[2].categories.some(row => row.id === other.id)).toBe(false)
  expect(suggestedFolder(revised.owners[1], '業務のシステム')).toBeUndefined()
  const shopping = plan.owners[0].categories[2]
  const relocated = planCategories(restored.map(row => row.id === shopping.id ? { ...row, title: '備品の注文', parentId: plan.owners[1].id } : row), 'personal')
  expect(suggestedFolder(relocated.owners[1], '買い物')?.id).toBe(shopping.id)
  expect(suggestedFolder(relocated.owners[0], '買い物')).toBeUndefined()
  expect(referenceEntries(moved, other.id)).toHaveLength(0)
})

it('refuses cross-space choices and references outside the other company', () => {
  const entry = login()
  const entries = [entry, ...legacyRoots()]
  const plan = planCategories(entries, 'personal')
  const folderId = plan.owners[1].categories[0].id
  expect(() => applyCategoryChoices([{ ...entry, space: 'shared' }, ...entries.slice(1)], 'personal', plan, [{ entryId: entry.id, folderId }])).toThrow()
  expect(() => applyCategoryChoices(entries, 'personal', plan, [{ entryId: entry.id, folderId, referenceId: plan.owners[0].id }])).toThrow()
})

it('rejects an imported organize proposal that places an owner under another folder', () => {
  const roots = legacyRoots()
  const plan = planCategories(roots, 'personal')
  const entries = applyCategoryChoices(roots, 'personal', plan, [], true)
  const owner = plan.owners[1]
  const reviewed = reviewChanges(entries, { version: 1, space: 'personal', changes: [
    { op: 'create-group', id: 'new:single', title: '追加先', parentId: null, reason: '' },
    { op: 'move', id: owner.id, parentId: 'new:single', reason: '' },
    { op: 'move', id: owner.id, parentId: plan.owners[0].id, reason: '' },
    { op: 'rename', id: owner.id, title: '会社で使う', reason: '' },
  ] })
  expect(reviewed[1].problem).toBeTruthy()
  expect(reviewed[2].problem).toBeTruthy()
  expect(reviewed[3].problem).toBeNull()
  const accepted = new Set(reviewed.map(item => item.key))
  const applied = applyChanges(entries, reviewed, accepted, '2026-11-22T12:00:00Z')
  expect(applied.entries.find(row => row.id === owner.id)).toMatchObject({ parentId: null, title: '会社で使う' })
  expect(applied.entries.find(row => row.title === '追加先')?.categoryKey).toBeUndefined()
  const stale = reviewChanges(entries.map(row => ({ ...row, categoryKey: undefined })), {
    version: 1, space: 'personal', changes: [reviewed[2].change],
  })
  expect(stale[0].problem).toBeNull()
  expect(applyChanges(entries, stale, new Set([stale[0].key]), '2026-11-22T12:00:00Z').applied).toBe(0)
})

it('keeps the ids an existing vault gives to folders that are not created yet', () => {
  // Devices that create the same folder offline must agree on its id, also with older versions.
  const root = { ...legacyRoots()[0], id: 'eeebbedd-d5ef-4890-a711-000000000120' }
  const plan = planCategories([root], 'personal')
  expect(plan.owners.find(owner => owner.id === root.id)?.categories.map(folder => folder.id)).toEqual([
    'eeebbedd-d5ef-4890-a711-000000000121', 'eeebbedd-d5ef-4890-a711-000000000122',
    'eeebbedd-d5ef-4890-a711-000000000128', 'eeebbedd-d5ef-4890-a711-000000000126',
  ])
})

it('treats any company registered in the vault alike, whatever its name', () => {
  const entry = login()
  const roots = ['アルファ商事', 'ベータ工業'].map(title => ({ ...legacyRoots()[0], id: crypto.randomUUID(), title, categoryKey: title }))
  const entries = [entry, ...roots]
  const plan = planCategories(entries, 'personal')
  expect(plan.owners.map(owner => owner.title)).toEqual(['個人', 'アルファ商事', 'ベータ工業', '未分類'])
  const ids = plan.owners.flatMap(owner => [owner.id, ...owner.categories.map(folder => folder.id)])
  expect(new Set(ids).size).toBe(ids.length)
  const [main, other] = [plan.owners[1].categories[2], plan.owners[2].categories[2]]
  const next = applyCategoryChoices(entries, 'personal', plan, [{ entryId: entry.id, folderId: main.id, referenceId: other.id }])
  expect(referenceEntries(next, other.id).map(row => row.id)).toEqual([entry.id])
})
