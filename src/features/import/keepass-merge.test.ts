import { describe, expect, it } from 'vitest'
import type { VaultEntry } from '../vault/types'
import { applyKeePassImport, parseKeePassCsv, parseKeePassXml, planKeePassImport, verifyKeePassImport, type KeePassEntry } from './keepass'
import { applyNotesCandidates, findNotesCandidates, findUnifyCandidates, mergeKeePassDocuments, normalizeTitle, toKeePassXml, verifyMerge } from './keepass-merge'

// Hand-made fixture (no secrets): builds fictional KeePass XML branched into 3 lines.
interface Spec { uuid: string; group: string[]; title: string; user: string; pass: string; url?: string; notes?: string; modified: string; tags?: string; custom?: Array<[string, string]>; recycle?: boolean }

function entryXml(spec: Spec): string {
  const strings = [['Title', spec.title], ['UserName', spec.user], ['Password', spec.pass], ['URL', spec.url ?? ''], ['Notes', spec.notes ?? ''], ...(spec.custom ?? [])]
  return `<Entry><UUID>${spec.uuid}</UUID><Tags>${spec.tags ?? ''}</Tags><Times><CreationTime>2024-01-01T00:00:00Z</CreationTime><LastModificationTime>${spec.modified}</LastModificationTime><Expires>False</Expires></Times>${strings.map(([key, value]) => `<String><Key>${key}</Key><Value>${value.replace(/&/g, '&amp;').replace(/</g, '&lt;')}</Value></String>`).join('')}<History /></Entry>`
}

function fileXml(name: string, specs: Spec[]): string {
  const groups = new Map<string, Spec[]>()
  for (const spec of specs.filter((item) => !item.recycle)) { const key = spec.group.join('/'); groups.set(key, [...(groups.get(key) ?? []), spec]) }
  const tree = (prefix: string[]): string => {
    const own = groups.get(prefix.join('/')) ?? []
    const childNames = [...new Set([...groups.keys()].filter((key) => key.startsWith(prefix.length ? `${prefix.join('/')}/` : '') && key !== prefix.join('/')).map((key) => key.split('/')[prefix.length]))]
    return `${own.map(entryXml).join('')}${childNames.map((child) => `<Group><UUID>g-${[...prefix, child].join('-')}</UUID><Name>${child}</Name>${tree([...prefix, child])}</Group>`).join('')}`
  }
  const recycle = specs.filter((spec) => spec.recycle)
  return `<?xml version="1.0"?><KeePassFile><Meta><DatabaseName>${name}</DatabaseName><RecycleBinUUID>rb</RecycleBinUUID></Meta><Root><Group><UUID>root</UUID><Name>Root</Name>${tree([])}<Group><UUID>rb</UUID><Name>ごみ箱</Name>${recycle.map(entryXml).join('')}</Group></Group></Root></KeePassFile>`
}

const base: Spec[] = [
  { uuid: 'u1', group: ['インターネット'], title: 'Example Mail', user: 'alice', pass: 'p-old', url: 'https://mail.example.com/', notes: 'ID: alice-id\n復旧コード: 1234-5678', modified: '2025-01-01T00:00:00Z' },
  { uuid: 'u2', group: ['ネットショップ'], title: 'Shop A', user: 'bob', pass: 'shop-a', url: 'https://shop-a.example/', notes: '共通メモ', modified: '2025-01-01T00:00:00Z', tags: 'buy' },
  { uuid: 'u3', group: ['公的機関', '税務'], title: '税ポータル', user: 'tax', pass: 'tax-pass', notes: '利用者識別番号: 0000\n暗証番号: 9999', modified: '2025-01-01T00:00:00Z' },
]
const iphone = fileXml('iphone', base)
const notebook = fileXml('notebook', [
  { ...base[0], pass: 'p-notebook', notes: 'ID: alice-id\n復旧コード: 1234-5678\nノートで追記した行', modified: '2025-03-01T00:00:00Z' },
  base[1], base[2],
  { uuid: 'u4', group: ['ソフトウェア'], title: 'Notebook Only', user: 'n', pass: 'n-pass', modified: '2025-02-01T00:00:00Z' },
])
const pcnas = fileXml('pc-nas', [
  { ...base[0], pass: 'p-pcnas', user: 'alice2', notes: 'PC で書き換えた備考', modified: '2025-05-01T00:00:00Z', tags: 'mail', custom: [['暗証番号', '4321']] },
  { ...base[1], notes: '共通メモ', modified: '2025-01-01T00:00:00Z', tags: 'shop' },
  base[2],
  { uuid: 'u5', group: ['たから'], title: 'example mail', user: 'alice', pass: 'dup', url: 'https://mail.example.com/login', modified: '2025-04-01T00:00:00Z' },
  { uuid: 'u6', group: ['ごみ箱'], title: '削除済み', user: 'x', pass: 'x', modified: '2025-01-01T00:00:00Z', recycle: true },
])

const sources = () => [
  { name: 'iphone', document: parseKeePassXml(iphone) }, { name: 'notebook', document: parseKeePassXml(notebook) }, { name: 'pc-nas', document: parseKeePassXml(pcnas) },
]
const byUuid = (entries: KeePassEntry[], uuid: string) => entries.find((entry) => entry.uuid === uuid)!

describe('3-way merge by UUID', () => {
  const result = mergeKeePassDocuments(sources(), { mergeDate: '2026-08-23' })
  it('adopts the newest LastModificationTime per UUID and counts identical / updated / added', () => {
    expect(result.summary).toMatchObject({ adopted: 5, identical: 1, updated: 2, added: 2, excludedRecycleBin: 1, bySource: { iphone: 0, notebook: 1, 'pc-nas': 4 } })
    const mail = byUuid(result.document.entries, 'u1')
    expect(mail.password).toBe('p-pcnas'); expect(mail.username).toBe('alice2'); expect(mail.modified).toBe('2025-05-01T00:00:00.000Z')
    expect(result.document.entries.map((entry) => entry.uuid).sort()).toEqual(['u1', 'u2', 'u3', 'u4', 'u5'])
  })
  it('keeps every note character: newest first, then the losing versions with a source label', () => {
    const mail = byUuid(result.document.entries, 'u1')
    expect(mail.notes.startsWith('PC で書き換えた備考')).toBe(true)
    expect(mail.notes).toContain('--- 旧版 (notebook 2025-03-01) ---\nID: alice-id\n復旧コード: 1234-5678\nノートで追記した行')
    // The iPhone version's notes are wholly contained in the notebook version's, so they are not appended twice
    expect(mail.notes.match(/--- 旧版/g)).toHaveLength(1)
    expect(mail.notes).toContain('【統合 2026-08-23 / notebook版との差分: UserName・Password】')
    expect(mail.notes).toContain('【統合 2026-08-23 / iphone版との差分: UserName・Password】')
    expect(mail.notes).not.toContain('p-notebook'); expect(mail.notes).not.toContain('p-old')
  })
  it('unions tags and custom fields, and records losers as previous versions for History', () => {
    const mail = result.entries.find((entry) => entry.uuid === 'u1')!
    expect(mail.tags).toEqual(['mail'])
    expect(mail.custom).toEqual([{ key: '暗証番号', value: '4321', protected: false }])
    expect(mail.previousVersions.map((entry) => entry.password)).toEqual(['p-notebook', 'p-old'])
    expect(mail.losers.map((loser) => loser.sourceName)).toEqual(['notebook', 'iphone'])
    const shop = result.entries.find((entry) => entry.uuid === 'u2')!
    expect(shop.status).toBe('updated'); expect([...shop.tags].sort()).toEqual(['buy', 'shop'])
    expect(shop.notes).toBe('共通メモ')
  })
  it('maps the group tree 1:1 (nested) and excludes the recycle bin by default', () => {
    expect(result.document.groups.map((group) => group.path.join('/')).sort()).toEqual(['たから', 'インターネット', 'ソフトウェア', 'ネットショップ', '公的機関', '公的機関/税務'])
    expect(byUuid(result.document.entries, 'u3').groupPath).toEqual(['公的機関', '税務'])
    expect(mergeKeePassDocuments(sources(), { includeRecycleBin: true }).summary.adopted).toBe(6)
  })
  it('lists unify candidates (normalized title / URL host across different groups) without acting', () => {
    expect(normalizeTitle('Ｅｘａｍｐｌｅ Mail')).toBe('examplemail')
    const candidates = findUnifyCandidates(result.entries)
    expect(candidates).toHaveLength(1)
    expect(candidates[0].reason).toBe('title')
    expect(candidates[0].members.map((member) => member.fullPath).sort()).toEqual(['たから / example mail', 'インターネット / Example Mail'])
  })
  it('proposes notes-derived child candidates (label: value) and never changes the original notes', () => {
    const candidates = findNotesCandidates(result.document.entries)
    expect(candidates.map((candidate) => candidate.title).sort()).toEqual(['Example Mail / ID', 'Example Mail / 復旧コード', '税ポータル / 利用者識別番号', '税ポータル / 暗証番号'])
    const recovery = candidates.find((candidate) => candidate.label === '復旧コード')!
    expect(recovery.sensitive).toBe(true); expect(recovery.purpose).toBe('password'); expect(recovery.value).toBe('1234-5678')
    expect(candidates.find((candidate) => candidate.label === 'ID')?.purpose).toBe('username')
    expect(byUuid(result.document.entries, 'u3').notes).toBe('利用者識別番号: 0000\n暗証番号: 9999')
  })
})

describe('verification and XML round-trip', () => {
  it('verifyMerge finds every UUID, matches adopted field SHA-256 and keeps all notes', async () => {
    const result = mergeKeePassDocuments(sources())
    const verify = await verifyMerge(sources(), result)
    expect(verify).toMatchObject({ ok: true, expectedUuids: 5, foundUuids: 5, mismatches: [] })
    expect(verify.fieldsChecked).toBe(20); expect(verify.notesChecked).toBe(9)
    const tampered = { document: { ...result.document, entries: result.document.entries.map((entry) => entry.uuid === 'u1' ? { ...entry, password: 'p-old', notes: '' } : entry).filter((entry) => entry.uuid !== 'u4') } }
    const bad = await verifyMerge(sources(), tampered)
    expect(bad.ok).toBe(false)
    expect(bad.mismatches.map((item) => `${item.uuid}:${item.field}`)).toEqual(['u1:Password', 'u1:Notes', 'u1:Notes', 'u1:Notes', 'u4:entry'])
  })
  it('toKeePassXml writes KeePass 2.x XML that re-parses to the same entries with losers in History', async () => {
    const result = mergeKeePassDocuments(sources())
    const xml = toKeePassXml(result, { now: '2026-08-23T00:00:00.000Z' })
    expect(xml).not.toContain('\u0000')
    const reread = parseKeePassXml(xml)
    expect(reread.entries.map((entry) => entry.uuid).sort()).toEqual(['u1', 'u2', 'u3', 'u4', 'u5'])
    expect(byUuid(reread.entries, 'u1').historyCount).toBe(2)
    expect(byUuid(reread.entries, 'u1').notes).toBe(byUuid(result.document.entries, 'u1').notes)
    expect(byUuid(reread.entries, 'u3').groupPath).toEqual(['公的機関', '税務'])
    expect((await verifyMerge(sources(), { document: reread })).ok).toBe(true)
  })
  it('flows into the existing plan/apply/verify and adds approved notes candidates as sibling entries', async () => {
    const result = mergeKeePassDocuments(sources())
    const plan = planKeePassImport(result.document, [], { space: 'personal' })
    const applied = applyKeePassImport(plan, [], { space: 'personal', conflict: 'skip' })
    expect(applied.added).toBe(5)
    expect((await verifyKeePassImport(result.document, applied.entries, { space: 'personal' })).ok).toBe(true)
    const approved = result.notesCandidates.filter((candidate) => candidate.label === '復旧コード' || candidate.label === '暗証番号')
    const map = new Map(result.document.entries.map((entry) => [entry.uuid, entry]))
    const extra = applyNotesCandidates(applied.entries, approved, map, { space: 'personal', now: () => '2026-08-23T00:00:00.000Z' })
    expect(extra).toMatchObject({ added: 2, skipped: 0 })
    const child = extra.entries.find((entry) => entry.title === 'Example Mail / 復旧コード') as VaultEntry
    const parent = extra.entries.find((entry) => entry.kind === 'login' && entry.title === 'Example Mail') as VaultEntry
    expect(child.parentId).toBe(parent.parentId)
    expect(child.fields).toHaveLength(1); expect(child.fields[0]).toMatchObject({ purpose: 'password', sensitive: true, value: '1234-5678' })
    expect(child.tags).toContain('備考由来')
    // The description (notes) of the original parent entry is unchanged
    expect(parent.description).toContain('PC で書き換えた備考')
  })
})

describe('files without UUIDs', () => {
  it('keeps every row of two CSV files as its own vault item', async () => {
    const csv = (title: string) => parseKeePassCsv(`"Account","Login Name","Password","Web Site","Comments"\n"${title}","${title}-user","${crypto.randomUUID()}","https://${title}.example.test/","${title} notes"\n`)
    const sources = [{ name: 'export', document: csv('first') }, { name: 'export', document: csv('second') }]
    const merged = mergeKeePassDocuments(sources)
    const plan = planKeePassImport(merged.document, [], { space: 'personal' })
    const { entries } = applyKeePassImport(plan, [], { space: 'personal', conflict: 'skip' })

    expect(entries.map((entry) => entry.title).sort()).toEqual(['first', 'second'])
    expect(new Set(entries.map((entry) => entry.id)).size).toBe(2)
    expect(await verifyMerge(sources, merged)).toMatchObject({ ok: true, expectedUuids: 2, foundUuids: 2, mismatches: [] })
  })
})
