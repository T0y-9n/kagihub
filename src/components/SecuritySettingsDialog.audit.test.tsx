import { renderToStaticMarkup } from 'react-dom/server'
import { readFileSync } from 'node:fs'
import { expect, it } from 'vitest'
import { parseUseOnlyCatalogEntryV1 } from '../core/useOnlySharing'
import { buildPasswordAudit, findEntrySecurityIssues } from '../features/security/passwordSecurity'
import { planDuplicateEntryMerge } from '../features/vault/duplicateEntries'
import type { SpaceKind, VaultEntry } from '../features/vault/types'
import { SecuritySettingsDialog } from './SecuritySettingsDialog'

function getByRole(html: string, role: 'heading' | 'radio' | 'button', name: string): string {
  const candidates = role === 'heading'
    ? html.match(/<h[1-6][^>]*>[\s\S]*?<\/h[1-6]>/gu) ?? []
    : role === 'radio'
      ? html.match(/<input[^>]*type="radio"[^>]*>/gu) ?? []
      : html.match(/<button[^>]*>[\s\S]*?<\/button>/gu) ?? []
  const found = candidates.find((candidate) => {
    const aria = candidate.match(/aria-label="([^"]+)"/u)?.[1]
    const visible = candidate.replace(/<[^>]+>/gu, '').replace(/&quot;/gu, '"').trim()
    return (aria ?? visible).includes(name)
  })
  if (!found) throw new Error(`${role}「${name}」が画面にありません`)
  return found
}

function item(space: SpaceKind, id: string, title: string, password: string, parentId: string | null = null): VaultEntry {
  return { space, id, title, kind: 'login', parentId, description: '', environment: 'local', ownerLabel: '',
    url: '', tags: [], favorite: false, updatedAt: '', fields: [
      { id: 'pw', label: 'パスワード', purpose: 'password', value: password, sensitive: true, autofill: true },
    ] }
}

const weakPassword = crypto.randomUUID().slice(0, 7)
const strongPassword = crypto.randomUUID() + 'Aa!'
const group = (space: SpaceKind, title: string): VaultEntry => ({ ...item(space, 'folder', title, ''), kind: 'group' })
const personal = item('personal', 'same', '試験A', weakPassword, 'folder')
const shared = item('shared', 'same', '試験B', weakPassword, 'folder')
const entries = [group('personal', '個人組'), personal, group('shared', '共有組'), shared,
  item('personal', 'empty', '空欄', ''), item('shared', 'strong', '単独', strongPassword)]

it('同じIDを持つ二つの金庫の弱い値と使い回しを正しい完全パスで一覧にする', () => {
  const rows = buildPasswordAudit(entries)
  expect(rows.map(({ space, id, path, strength, reuseCount }) => ({ space, id, path, strength, reuseCount }))).toEqual([
    { space: 'personal', id: 'same', path: '個人 / 個人組 / 試験A', strength: 'weak', reuseCount: 1 },
    { space: 'shared', id: 'same', path: '共有 / 共有組 / 試験B', strength: 'weak', reuseCount: 1 },
    { space: 'personal', id: 'empty', path: '個人 / 空欄', strength: 'empty', reuseCount: 0 },
  ])
  expect(JSON.stringify(rows)).not.toContain(weakPassword)
  expect(JSON.stringify(rows)).not.toContain(strongPassword)
})

it('強い値でも同じ値があれば表示し、空欄同士は使い回しと数えない', () => {
  const rows = buildPasswordAudit([item('shared', 'a', 'A', strongPassword), item('personal', 'b', 'B', strongPassword),
    item('personal', 'c', 'C', ''), item('shared', 'd', 'D', '')])
  expect(rows.map(row => row.reuseCount)).toEqual([1, 1, 0, 0])
})

it('利用専用の受取カタログは監査の入力型に含まず、混在しても結果や件数に含めない', () => {
  const received = parseUseOnlyCatalogEntryV1({ schema_version: 1, share_id: crypto.randomUUID(), entry_ref: crypto.randomUUID(),
    display_title: '受取項目', category_path: '受取先', allowed_origins: ['https://fixture.test'], access_mode: 'use_only',
    usable: true, revision: 1 })
  expect(received).not.toBeNull()
  // @ts-expect-error The recipient catalog must not be accepted as a readable vault entry.
  const rows = buildPasswordAudit([personal, received!])
  expect(rows).toHaveLength(1)
  expect(rows[0]?.reuseCount).toBe(0)
  expect(JSON.stringify(rows)).not.toContain('受取項目')
})

it('一覧から開く詳細にも別の金庫の正しい完全パスを表示する', () => {
  expect(findEntrySecurityIssues(personal, entries).find(f => f.code === 'reused-password')?.relatedPaths)
    .toEqual(['共有 / 共有組 / 試験B'])
})

it('セキュリティ画面に対象と未確認理由を示し、パスワードの値は載せない', () => {
  const html = renderToStaticMarkup(<SecuritySettingsDialog entries={entries} value={5} onChange={() => {}}
    onOpenEntry={() => {}} onClose={() => {}} />)
  for (const label of ['弱いパスワード', '使い回し', '個人 / 個人組 / 試験A', '共有 / 共有組 / 試験B',
    '漏えい', '未確認', '照合', '自動ロック', 'role="dialog"']) expect(html).toContain(label)
  expect(html).not.toContain(weakPassword)
  expect(html).not.toContain(strongPassword)
})

it('安全の点数と外す操作を画面内に出し、外した項目を畳んだ一覧へ移す', () => {
  const ignored: VaultEntry = { ...personal, auditIgnore: { kinds: ['weak', 'reused'], at: '2026-12-02T07:00:00.000Z' } }
  const html = renderToStaticMarkup(<SecuritySettingsDialog entries={[ignored, entries.at(-1)!]} value={5} onChange={() => {}}
    onAuditIgnore={async () => {}} onOpenEntry={() => {}} onClose={() => {}} />)

  expect(html).toContain('金庫の安全の点数')
  expect(html).toContain('100点・良好')
  expect(html).toContain('問題がないログインの割合')
  expect(html).toContain('外した項目 1件')
  expect(getByRole(html, 'button', '試験Aを点検へ戻す')).not.toContain('disabled')
  expect(html).not.toContain('個人 / 個人組 / 試験A</strong><small>弱いパスワード')
})

it('共有を書けない人には共有項目を点検から外す操作を許さない', () => {
  const html = renderToStaticMarkup(<SecuritySettingsDialog entries={[shared]} value={5} onChange={() => {}}
    canMergeShared={false} onAuditIgnore={async () => {}} onOpenEntry={() => {}} onClose={() => {}} />)
  expect(getByRole(html, 'button', '試験Bをこの点検から外す')).toContain('disabled')
})

it('流出をすぐ知らせる窓の入り切りを、セキュリティ画面に出す', () => {
  const render = (on: boolean) => renderToStaticMarkup(<SecuritySettingsDialog entries={entries} value={5} onChange={() => {}}
    onListAutoChange={() => {}} breachAlert={on} onBreachAlertChange={() => {}} onOpenEntry={() => {}} onClose={() => {}} />)
  const on = render(true)
  expect(on).toContain('流出を見つけたら、すぐに窓で知らせて変更を促す')
  const box = (html: string) => html.match(/<input[^>]*aria-describedby="breach-alert-help"[^>]*>/)?.[0] ?? ''
  expect(box(on)).toContain('type="checkbox"')
  expect(box(on)).toContain('checked=""')
  expect(box(render(false))).toContain('type="checkbox"')
  expect(box(render(false))).not.toContain('checked')
})

it('PC のロックで金庫もロックする入り切りを、デスクトップの時だけ出す', () => {
  const render = (on: boolean, desktop = true) => renderToStaticMarkup(<SecuritySettingsDialog entries={entries} value={5} onChange={() => {}}
    lockWithComputer={on} onLockWithComputerChange={desktop ? () => {} : undefined} onOpenEntry={() => {}} onClose={() => {}} />)
  const box = (html: string) => html.match(/<input[^>]*aria-describedby="lock-with-computer-help"[^>]*>/)?.[0] ?? ''
  expect(render(true)).toContain('PC のロック時とスリープ時に金庫をロックする')
  expect(box(render(true))).toContain('checked=""')
  expect(box(render(false))).toContain('type="checkbox"')
  expect(box(render(false))).not.toContain('checked')
  expect(box(render(true, false))).toBe('')
})

it('重なった項目を役割と固有の名前で選べ、IDと秘密値を画面の木へ出さない', () => {
  const secretA = crypto.randomUUID(), secretB = crypto.randomUUID()
  const duplicate = (id: string, title: string, url: string, secret: string): VaultEntry => ({
    ...item('personal', id, title, secret, 'duplicate-folder'), url,
    fields: [
      { id: `${id}-user`, label: 'ID', purpose: 'username', value: 'operator', sensitive: false, autofill: true },
      { id: `${id}-secret`, label: '秘密', purpose: 'password', value: secret, sensitive: true, autofill: true },
    ],
  })
  const duplicateEntries = [
    { ...group('personal', '業務'), id: 'duplicate-folder' },
    duplicate('candidate-a', '管理画面', 'https://www.Example.test/login', secretA),
    duplicate('candidate-b', '管理画面の旧項目', 'https://example.test/admin', secretB),
    duplicate('candidate-c', '管理画面', 'https://other.test/login', crypto.randomUUID()),
    duplicate('candidate-d', '管理画面の旧項目', 'https://www.other.test/admin', crypto.randomUUID()),
  ]
  const html = renderToStaticMarkup(<SecuritySettingsDialog entries={duplicateEntries} value={5} onChange={() => {}}
    onOpenEntry={() => {}} onMergeDuplicate={async () => {}} onClose={() => {}} />)

  expect(getByRole(html, 'heading', '重なった項目')).toContain('重なった項目')
  expect(getByRole(html, 'radio', '候補1「管理画面」を残す')).toContain('type="radio"')
  expect(getByRole(html, 'radio', '候補2「管理画面の旧項目」を残す')).toContain('type="radio"')
  const merge = getByRole(html, 'button', '組1をまとめる')
  expect(merge).toContain('disabled')
  expect(html).toContain('パスワードは違います')
  const radioNames = [...html.matchAll(/<input[^>]*type="radio"[^>]*aria-label="([^"]+)"/gu)].map((match) => match[1]!)
  expect(new Set(radioNames).size).toBe(radioNames.length)
  expect(html).not.toContain('operator')
  expect(html).not.toContain(secretA)
  expect(html).not.toContain(secretB)
})

it('二つの空間で項目IDが同じでも、それぞれの場所を取り違えない', () => {
  const sameIdEntries: VaultEntry[] = []
  for (const [space, folderTitle] of [['personal', '個人の組'], ['shared', '共有の組']] as const) {
    sameIdEntries.push({ ...group(space, folderTitle), id: 'same-folder' })
    for (const suffix of ['a', 'b']) sameIdEntries.push({
      ...item(space, `same-${suffix}`, `${folderTitle}${suffix}`, crypto.randomUUID(), 'same-folder'),
      url: `https://example.test/${suffix}`,
      fields: [
        { id: `${space}-${suffix}-user`, label: 'ID', purpose: 'username', value: 'operator', sensitive: false, autofill: true },
        { id: `${space}-${suffix}-secret`, label: '秘密', purpose: 'password', value: crypto.randomUUID(), sensitive: true, autofill: true },
      ],
    })
  }
  const html = renderToStaticMarkup(<SecuritySettingsDialog entries={sameIdEntries} value={5} onChange={() => {}}
    onOpenEntry={() => {}} onClose={() => {}} />)
  expect(html).toContain('場所：個人 / 個人の組')
  expect(html).toContain('場所：共有 / 共有の組')
  expect(html).not.toContain('場所：個人 / 共有の組')
  expect(html).not.toContain('場所：共有 / 個人の組')
})

it('共有金庫の編集権限がない時は共有の組だけを読み取り専用で出す', () => {
  const secret = crypto.randomUUID()
  const duplicate = (space: SpaceKind, id: string, url: string): VaultEntry => ({
    ...item(space, id, `項目${id}`, secret), url,
    fields: [
      { id: `${id}-user`, label: 'ID', purpose: 'username', value: 'operator', sensitive: false, autofill: true },
      { id: `${id}-secret`, label: '秘密', purpose: 'password', value: secret, sensitive: true, autofill: true },
    ],
  })
  const duplicateEntries = [
    duplicate('personal', 'personal-a', 'https://example.test/a'),
    duplicate('personal', 'personal-b', 'https://example.test/b'),
    duplicate('shared', 'shared-a', 'https://example.test/a'),
    duplicate('shared', 'shared-b', 'https://example.test/b'),
  ]
  const html = renderToStaticMarkup(<SecuritySettingsDialog entries={duplicateEntries} value={5} onChange={() => {}}
    canMergeShared={false} onOpenEntry={() => {}}
    onMergeDuplicate={async (candidate, keeperId) => { planDuplicateEntryMerge(duplicateEntries, candidate, keeperId) }}
    onClose={() => {}} />)

  expect(getByRole(html, 'radio', '組1の候補1')).not.toContain('disabled')
  expect(getByRole(html, 'radio', '組2の候補1')).toContain('disabled')
  expect(html).toContain('共有金庫の編集権限が必要です')
})

it('長い項目名と場所を窓の幅で折り返す', () => {
  const css = readFileSync(new URL('../App.css', import.meta.url), 'utf8')
  expect(css).toMatch(/\.duplicate-entry-option > span\s*\{[^}]*min-width:\s*0/gu)
  expect(css).toMatch(/\.duplicate-entry-option (?:strong|small)[^{]*\{[^}]*overflow-wrap:\s*anywhere/gu)
})

it('暗号化されていない http のサイトを出し、https に直す操作と外す操作を並べる（共有は書ける人だけ）', () => {
  const plain = { ...item('personal', 'http-a', '古い店', strongPassword), url: 'http://shop.example.com/login' }
  const lan = { ...item('personal', 'http-lan', '家のNAS', crypto.randomUUID() + 'Aa!'), url: 'http://192.168.0.10/' }
  const team = { ...item('shared', 'http-b', '共有の古い店', crypto.randomUUID() + 'Aa!'), url: 'http://team.example.com/' }
  const render = (canWrite: boolean) => renderToStaticMarkup(<SecuritySettingsDialog entries={[plain, lan, team]} value={5} onChange={() => {}}
    canMergeShared={canWrite} onAuditIgnore={async () => {}} onUpgradeHttps={async () => {}} onOpenEntry={() => {}} onClose={() => {}} />)
  const html = render(false)

  expect(getByRole(html, 'heading', '暗号化されていないサイト')).toContain('暗号化されていないサイト')
  expect(html).toContain('http://shop.example.com/login')
  expect(html).not.toContain('家のNAS')
  expect(getByRole(html, 'button', '古い店をhttps://に直す')).not.toContain('disabled')
  expect(getByRole(html, 'button', '古い店をこの点検から外す')).not.toContain('disabled')
  expect(getByRole(html, 'button', '共有の古い店をhttps://に直す')).toContain('disabled')
  expect(getByRole(render(true), 'button', '共有の古い店をhttps://に直す')).not.toContain('disabled')
  expect(html).toContain('暗号化されていないサイトだけの項目は半分に数えます')
})
