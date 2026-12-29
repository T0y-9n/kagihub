import { renderToStaticMarkup } from 'react-dom/server'
import { describe, expect, it } from 'vitest'
import type { PasswordCaptureCandidate } from '../features/vault/passwordCapture'
import type { VaultEntry } from '../features/vault/types'
import { suggestedEntryFolderIds } from '../features/vault/categories'
import { confirmedCaptureDecision, prepareCaptureReview } from './passwordCaptureReview'
import { PasswordCaptureDialog } from './PasswordCaptureDialog'

function candidate(): PasswordCaptureCandidate {
  return { id: crypto.randomUUID(), tabId: 1, documentId: 'doc', origin: 'https://login.example.test',
    capturedAt: Date.now(), expiresAt: Date.now() + 60000, username: crypto.randomUUID(), password: crypto.randomUUID(), passwordKind: 'current' }
}

function login(capture: PasswordCaptureCandidate, id: string, title: string): VaultEntry {
  return { id, title, kind: 'login', space: 'personal', parentId: null, ownerLabel: '', updatedAt: '', favorite: false,
    tags: [], description: '', url: capture.origin, environment: 'cloud', fields: [
      { id: 'user', label: 'ID', value: capture.username, purpose: 'username', sensitive: false, autofill: true },
      { id: 'pass', label: 'PW', value: capture.password, purpose: 'password', sensitive: true, autofill: true },
    ] }
}

describe('保存候補の確認画面', () => {
  it('候補を閉じる操作と金庫へ保存せず破棄する操作を分ける', async () => {
    const input = candidate()
    const review = await prepareCaptureReview(input, [], ['personal'])
    const html = renderToStaticMarkup(<PasswordCaptureDialog review={review} entries={[]} busy={false} onConfirm={() => {}} onClose={() => {}} onDiscard={() => {}} />)
    expect(html).toContain('保存せず閉じる')
    expect(html).toContain('候補を破棄')
    expect(html).not.toContain(input.username)
    expect(html).not.toContain(input.password)
  })

  it('同じアカウントの複数項目は選択前に保存できず、値はHTMLにも載せない', async () => {
    const input = candidate()
    const review = await prepareCaptureReview(input, [login(input, 'a', '主登録'), login(input, 'b', '予備登録')], ['personal'])
    const html = renderToStaticMarkup(<PasswordCaptureDialog review={review} entries={[login(input, 'a', '主登録')]} busy={false} onConfirm={() => {}} onClose={() => {}} />)
    expect(html.includes(input.username) || html.includes(input.password)).toBe(false)
    expect(html).toContain(input.origin)
    expect(html).toContain('主登録')
    expect(html).toContain('予備登録')
    expect(html).toContain('認証の成否は未確認')
    expect(html).toMatch(/class="primary" disabled/)
  })

  it('同じサイトの候補でも、送信したIDの一部を見てアカウントを選べる', async () => {
    for (const [username, prefix, suffix] of [['青空テスト営業@example.test', '青', '業'], ['南海テスト経理', '南', '理']]) {
      const input = { ...candidate(), username }
      const review = await prepareCaptureReview(input, [], ['personal'])
      const html = renderToStaticMarkup(<PasswordCaptureDialog review={review} entries={[]} busy={false} onConfirm={() => {}} onClose={() => {}} />)
      const hint = html.match(/<bdi>([^<]+)<\/bdi>/)?.[1] ?? ''
      expect(hint.startsWith(prefix) && hint.split('@')[0]!.endsWith(suffix)).toBe(true)
      expect(html.includes(username.split('@')[0]!) || hint.includes('example.test') || html.includes(input.password)).toBe(false)
    }
  })

  it('短いIDやパスワードを含むIDは、確認表示から内容を読み取れない', async () => {
    const input = candidate()
    await expect(prepareCaptureReview({ ...input, password: '' }, [], ['personal'])).rejects.toThrow('候補を確認できません')
    for (const username of ['猫', '🐼猫', input.password + '@example.test']) {
      const review = await prepareCaptureReview({ ...input, username }, [], ['personal'])
      const html = renderToStaticMarkup(<PasswordCaptureDialog review={review} entries={[]} busy={false} onConfirm={() => {}} onClose={() => {}} />)
      const hint = html.match(/<bdi>([^<]+)<\/bdi>/)?.[1] ?? ''
      expect(hint.length > 0).toBe(true)
      expect(hint.includes(Array.from(username)[0]!) || hint.includes(input.password.slice(0, 3))).toBe(false)
      expect(html.includes(input.password)).toBe(false)
    }
  })

  it('同名アカウントを保存先フォルダーと識別子末尾で見分けられる', async () => {
    const input = candidate()
    const groups: VaultEntry[] = [
      { id: 'folder-primary', title: '仕事用', kind: 'group', space: 'personal', parentId: null, ownerLabel: '', updatedAt: '', favorite: false, tags: [], description: '', environment: 'cloud', url: '', fields: [] },
      { id: 'folder-backup', title: '予備用', kind: 'group', space: 'personal', parentId: null, ownerLabel: '', updatedAt: '', favorite: false, tags: [], description: '', environment: 'cloud', url: '', fields: [] },
    ]
    const review = await prepareCaptureReview(input, [
      ...groups,
      { ...login(input, 'account-primary', '同じ名前'), parentId: 'folder-primary' },
      { ...login(input, 'account-primary2', '同じ名前'), parentId: 'folder-primary' },
      { ...login(input, 'account-backup', '同じ名前'), parentId: 'folder-backup' },
    ], ['personal'])
    const html = renderToStaticMarkup(<PasswordCaptureDialog review={review} entries={[]} busy={false} onConfirm={() => {}} onClose={() => {}} />)
    expect(html).toContain('仕事用')
    expect(html).toContain('予備用')
    expect(html).toContain('識別 -primary')
    expect(html).toContain('識別 primary2')
  })

  it('登録済みの同値でもサイトの結果を本人が確認する前は利用日時を更新できない', async () => {
    const input = candidate()
    const review = await prepareCaptureReview(input, [login(input, 'a', '主登録')], ['personal'])
    const html = renderToStaticMarkup(<PasswordCaptureDialog review={review} entries={[]} busy={false} onConfirm={() => {}} onClose={() => {}} />)
    expect(html.includes(input.username) || html.includes(input.password)).toBe(false)
    expect(html).toContain('利用日時だけ更新')
    expect(html).toContain('自分で確認しました')
    expect(html).toMatch(/type="checkbox"/)
    expect(html).not.toMatch(/type="checkbox"[^>]*checked/)
    expect(html).toMatch(/class="primary" disabled/)
  })

  it('サイトの受け入れを確認する前は決定を渡さず、確認後だけ siteAccepted を渡す', () => {
    const selection = { kind: 'mark-used' as const, entryId: 'a', space: 'personal' as const }

    expect(confirmedCaptureDecision(selection, false)).toBeNull()
    expect(confirmedCaptureDecision(selection, true)).toEqual({ ...selection, siteAccepted: true })
  })

  it('新規登録では保存先を明示的に選ぶまで決定できない', async () => {
    const input = candidate()
    const review = await prepareCaptureReview(input, [], ['personal'])
    const html = renderToStaticMarkup(<PasswordCaptureDialog review={review} entries={[]} busy={false} onConfirm={() => {}} onClose={() => {}} />)
    expect(html.includes(input.username) || html.includes(input.password)).toBe(false)
    expect(html).toContain('保存先のスペース')
    expect(html).toContain('保存先のフォルダー')
    expect(html).toMatch(/class="primary" disabled/)
  })

  it('existing same-name items suggest their chosen folder for a new capture', async () => {
    const input = candidate()
    const entries: VaultEntry[] = [
      { id: 'folder-custom', title: '仕事用', kind: 'group', space: 'personal', parentId: null,
        ownerLabel: '', updatedAt: '', favorite: false, tags: [], description: '', url: '', environment: 'other', fields: [] },
      { ...login(input, 'existing-same-name', 'login.example.test'), id: 'existing-same-name',
        url: 'https://another.example.test', parentId: 'folder-custom' },
    ]
    await prepareCaptureReview(input, entries, ['personal'])
    expect(suggestedEntryFolderIds(entries, 'personal', 'login.example.test', input.origin, [])).toEqual(new Set(['folder-custom']))
  })
})
