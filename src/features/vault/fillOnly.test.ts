import { readFileSync } from 'node:fs'
import { jsxAttribute } from '../../../test/sourceJsx'
import { join } from 'node:path'
import { describe, expect, it } from 'vitest'
import { mergeVaultDocuments } from '../../core/merge'
import { exportVaultCsv } from '../export/vaultExport'
import { documentFor, viewEntriesFromDocument } from '../../storage/vaultPersistence'
import { draftToEntry } from './entryDraft'
import {
  entriesForDesktopAutoType, fillOnlyHistoryView, fillOnlyViewEntries, hidesFillOnlySecrets, isFillOnly, movesFillOnlyOutOfShared,
} from './fillOnly'
import type { VaultEntryVersion } from '../../core'
import type { EntryDraft, VaultEntry } from './types'

const PLACE = 'https://care-office.test/login'

/** A shared login whose secrets are fresh random values, so a leak is found by searching for them. */
function login(overrides: Partial<VaultEntry> = {}): { entry: VaultEntry; secrets: string[] } {
  const password = crypto.randomUUID(), seed = crypto.randomUUID().replace(/-/g, '').toUpperCase().slice(0, 16)
  const noteValue = crypto.randomUUID(), pin = crypto.randomUUID()
  const totp = `otpauth://totp/care?secret=${seed}`
  return {
    secrets: [password, seed, noteValue, pin],
    entry: {
      id: crypto.randomUUID(), parentId: null, kind: 'login', title: '請求の窓口', url: PLACE,
      description: '月末に使う', ownerLabel: '', environment: 'cloud', space: 'shared', tags: [], favorite: false,
      updatedAt: new Date().toISOString(), fillOnly: true,
      fields: [
        { id: 'u', label: 'ログインID', purpose: 'username', value: 'office-staff', sensitive: false, autofill: true },
        { id: 'p', label: 'パスワード', purpose: 'password', value: password, sensitive: true, autofill: true },
        { id: 't', label: 'ワンタイム', purpose: 'otp-secret', value: totp, sensitive: true, autofill: true },
        { id: 'n', label: '秘密のメモ', purpose: 'text', value: noteValue, sensitive: true, autofill: false },
        // A secret purpose stays hidden even when someone unticked its "sensitive" box.
        { id: 'k', label: '暗証', purpose: 'secret', value: pin, sensitive: false, autofill: false },
      ],
      ...overrides,
    },
  }
}

function leaks(value: unknown, secrets: readonly string[]): string[] {
  const text = JSON.stringify(value)
  return secrets.filter(secret => text.includes(secret))
}

describe('入力だけの印（書けない員から値を隠す）', () => {
  it('印は共有の空間の項目にだけ効く', () => {
    expect(isFillOnly(login().entry)).toBe(true)
    expect(isFillOnly(login({ space: 'personal' }).entry)).toBe(false)
    expect(isFillOnly(login({ fillOnly: undefined }).entry)).toBe(false)
    expect(hidesFillOnlySecrets(login().entry, false)).toBe(true)
    expect(hidesFillOnlySecrets(login().entry, true)).toBe(false)
  })

  it('書けない員の一覧ではパスワード・TOTP の種・秘密の欄が空になり、名前・ユーザー名・URL・メモは残る', () => {
    const { entry, secrets } = login()
    const [shown] = fillOnlyViewEntries([entry], false)
    expect(leaks(shown, secrets)).toEqual([])
    expect(shown!.title).toBe('請求の窓口')
    expect(shown!.url).toBe(PLACE)
    expect(shown!.description).toBe('月末に使う')
    expect(shown!.fields.find(field => field.purpose === 'username')?.value).toBe('office-staff')
    expect(shown!.fillOnly).toBe(true)
    // The source list is left as it is: saves and the extension keep the real values.
    expect(leaks(entry, secrets)).toHaveLength(secrets.length)
  })

  it('書ける者の一覧はそのまま（同じ物を返す）', () => {
    const { entry, secrets } = login()
    const list = [entry]
    expect(fillOnlyViewEntries(list, true)).toBe(list)
    expect(leaks(fillOnlyViewEntries(list, true), secrets)).toHaveLength(secrets.length)
  })

  it('印の無い共有の項目と個人の項目は書けない員にもそのまま見える', () => {
    const plain = login({ fillOnly: undefined }), personal = login({ space: 'personal' })
    const shown = fillOnlyViewEntries([plain.entry, personal.entry], false)
    expect(shown[0]).toBe(plain.entry)
    expect(shown[1]).toBe(personal.entry)
  })

  it('サイトのパスワード変更の途中の値も隠す', () => {
    const proposal = crypto.randomUUID()
    const previous = crypto.randomUUID()
    const { entry } = login({ siteRotation: { id: 'r', origin: 'https://care-office.test', fieldId: 'p', purpose: 'password', previous, next: proposal } })
    expect(leaks(fillOnlyViewEntries([entry], false), [proposal, previous])).toEqual([])
  })

  it('書けない員の CSV の書き出しに値が出ない', () => {
    const { entry, secrets } = login()
    const csv = exportVaultCsv(fillOnlyViewEntries([entry], false), ['shared'])
    expect(leaks(csv, secrets)).toEqual([])
    expect(csv).toContain('office-staff')
    expect(leaks(exportVaultCsv(fillOnlyViewEntries([entry], true), ['shared']), secrets).length).toBeGreaterThan(0)
  })

  it('書けない員の履歴では今の版も過去の版も値を隠す（印を外す前の版も）', () => {
    const { entry, secrets } = login()
    const old = crypto.randomUUID()
    const version: VaultEntryVersion = {
      id: 'v1', entryId: entry.id, revision: 1, updatedAt: '2026-11-01T00:00:00.000Z', updatedByDeviceId: 'd',
      snapshot: {
        id: entry.id, parentId: null, kind: 'login', title: entry.title, urls: [{ id: 'url', url: PLACE, mode: 'exact' }],
        fields: [{ id: 'p', label: 'パスワード', purpose: 'password', value: old, sensitive: true, autofill: true }],
        tags: [], favorite: false, createdAt: '2026-11-01T00:00:00.000Z', updatedAt: '2026-11-01T00:00:00.000Z', updatedByDeviceId: 'd', revision: 1,
      },
    }
    const hidden = fillOnlyHistoryView(entry, [version], false)
    expect(leaks(hidden, [...secrets, old])).toEqual([])
    const open = fillOnlyHistoryView(entry, [version], true)
    expect(leaks(open, [old])).toEqual([old])
  })

  it('書けない員が印の付いた項目を個人へ移す保存を見つける（書ける者は移せる）', () => {
    const { entry } = login()
    const moved = [{ ...entry, space: 'personal' as const }]
    expect(movesFillOnlyOutOfShared([entry], moved, false)).toBe(true)
    expect(movesFillOnlyOutOfShared([entry], moved, true)).toBe(false)
    expect(movesFillOnlyOutOfShared([entry], [entry], false)).toBe(false)
  })

  it('デスクトップの Auto-Type には書けない員の印の付いた項目を渡さない（他の窓へ打てば見えるため）', () => {
    const hidden = login().entry, plain = login({ fillOnly: undefined }).entry
    expect(entriesForDesktopAutoType([hidden, plain], false)).toEqual([plain])
    expect(entriesForDesktopAutoType([hidden, plain], true)).toEqual([hidden, plain])
  })
})

describe('App が書けない員の口へ値を隠した一覧を渡す', () => {
  const app = readFileSync(join(process.cwd(), 'src/App.tsx'), 'utf8')
  it.each([
    ['書き出し', /<ExportDialog entries=\{exportEntries\}/],
    ['書き出しの一覧は値を隠して作る', /const exportEntries = useMemo\(\(\) => fillOnlyViewEntries\(entries, canWriteShared\)/],
    ['履歴（今と過去の版）', /fillOnlyHistoryView\(entry, versions, canWriteShared\)/],
    ['複製', /onDuplicate=\{detail\?\.kind === 'login' && !detail\.archived && !detailSecretsHidden/],
    ['編集の窓（参照の解決も隠した一覧で）', /<EntryDialog [^>]*allEntries=\{viewEntries\}[^>]*canMarkFillOnly=\{canWriteShared\}/],
    ['SSH の鍵の書き出し', /<SshKeyDialog entries=\{viewEntries\}/],
    ['近道のコピー', /purpose !== 'username' && hidesFillOnlySecrets\(detail, canWriteShared\)/],
    ['個人への移し替え', /const moveSpace = [^\n]*\n\s+if \(movesFillOnlyOutOfShared\(entries, next, canWriteShared\)\)/],
  ])('%s', (_name, pattern) => {
    expect(app).toMatch(pattern)
  })

  it('詳細の欄（目・コピー・大きく表示・QR・OS 登録）', () => {
    expect(jsxAttribute(app, 'DetailPane', 'secretsHidden')).toBe('{detailSecretsHidden}')
  })

  it('拡張の入力の道には本当の値の一覧を渡したまま', () => {
    expect(app).toMatch(/syncBrowserExtension\(shownEntries, currentId,/)
    expect(app).not.toMatch(/syncBrowserExtension\(viewEntries,/)
  })
})

describe('入力だけの印の保存と同期', () => {
  it('印は暗号化された文書に入り、読み戻しても残る', () => {
    const { entry } = login()
    const document = documentFor('shared', [entry], 'space-shared')
    expect(document.entries[0]!.fillOnly).toBe(true)
    expect(viewEntriesFromDocument(document, 'shared')[0]!.fillOnly).toBe(true)
  })

  it('印を付けるだけでも版が上がる（他の端末へ変更として届く）', () => {
    const { entry } = login({ fillOnly: undefined })
    const before = documentFor('shared', [entry], 'space-shared')
    const after = documentFor('shared', [{ ...entry, fillOnly: true }], 'space-shared', before)
    expect(after.entries[0]!.revision).toBe(before.entries[0]!.revision + 1)
  })

  it('片方の端末で印を付け、もう片方で名前を変えても、合わせた後に印が残る', () => {
    const { entry } = login({ fillOnly: undefined })
    const base = documentFor('shared', [entry], 'space-shared')
    const local = documentFor('shared', [{ ...entry, title: '請求の窓口（新）' }], 'space-shared', base)
    const remote = documentFor('shared', [{ ...entry, fillOnly: true }], 'space-shared', base)
    const merged = mergeVaultDocuments(base, local, remote).document.entries[0]!
    expect(merged.title).toBe('請求の窓口（新）')
    expect(merged.fillOnly).toBe(true)
  })

  it('編集の窓の下書きは印を持ち越し、外せば消え、個人へ移せば消える', () => {
    const { entry } = login()
    const draft: EntryDraft = {
      id: entry.id, parentId: null, kind: 'login', title: entry.title, url: PLACE, username: 'office-staff', password: crypto.randomUUID(),
      description: '', environment: 'cloud', ownerLabel: '', tags: '', favorite: false, space: 'shared',
    }
    const unmarked = { ...entry, fillOnly: undefined }
    expect(draftToEntry(draft, entry).fillOnly).toBe(true)
    expect(draftToEntry({ ...draft, fillOnly: false }, entry).fillOnly).toBeUndefined()
    expect(draftToEntry({ ...draft, space: 'personal' }, entry).fillOnly).toBeUndefined()
    expect(draftToEntry({ ...draft, fillOnly: true }, unmarked).fillOnly).toBe(true)
    expect(draftToEntry({ ...draft, kind: 'group', fillOnly: true }, unmarked).fillOnly).toBeUndefined()
  })
})
