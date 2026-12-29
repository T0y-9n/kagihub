import { renderToStaticMarkup } from 'react-dom/server'
import { describe, expect, it } from 'vitest'
import { revealUnlockFromQuickAccess } from '../desktop/quickAccess'
import { draftToEntry } from '../features/vault/entryDraft'
import { clearPendingDesktopAutoTypeTarget, readPendingDesktopAutoTypeTarget, rememberDesktopAutoTypeTarget } from '../features/vault/desktopAutoType'
import { moveQuickAccessSelection } from '../features/vault/quickAccessSelection'
import { QuickAccessDialog } from './QuickAccessDialog'

function getByRole(markup: string, role: string, name: string): string {
  const tags = markup.match(/<[^>]+>/gu) ?? []
  const found = tags.find(tag => tag.includes(`role="${role}"`) && tag.includes(`aria-label="${name}"`))
  if (!found) throw new Error(`role=${role} name=${name} がありません`)
  return found
}

describe('quick access dialog', () => {
  const secret = crypto.randomUUID()
  const identity = crypto.randomUUID()
  const entry = draftToEntry({ parentId: null, kind: 'login', title: '試験用の入口', url: 'https://quick.test/login',
    username: identity, password: secret, totp: 'otpauth://totp/quick.test?secret=ABCDEFGH', description: '',
    environment: 'cloud', ownerLabel: '', tags: '', favorite: false, space: 'personal' })

  it('names the dialog, search, result row and every action without putting values in the markup', () => {
    const html = renderToStaticMarkup(<QuickAccessDialog locked={false} entries={[entry]} />)
    expect(getByRole(html, 'dialog', 'すぐ呼べる検索')).toBeTruthy()
    expect(getByRole(html, 'combobox', '項目名またはURLで検索')).toContain('aria-expanded="true"')
    expect(getByRole(html, 'grid', '検索結果')).toBeTruthy()
    const publicName = '試験用の入口 https://quick.test/login 1件目'
    const row = getByRole(html, 'row', publicName)
    expect(row).toContain('aria-selected="true"')
    expect(html).toContain('aria-activedescendant="quick-access-result-0"')
    for (const name of [`${publicName}の既定の操作`, `${publicName}のIDをコピー`, `${publicName}のパスワードをコピー`,
      `${publicName}のワンタイムコードをコピー`, `${publicName}のサイトを開く`]) {
      expect(getByRole(html, 'button', name)).toBeTruthy()
    }
    expect(html).not.toContain(secret)
    expect(html).not.toContain(identity)
  })

  it('wraps keyboard selection without selecting a missing row', () => {
    expect(moveQuickAccessSelection(0, -1, 3)).toBe(2)
    expect(moveQuickAccessSelection(2, 1, 3)).toBe(0)
    expect(moveQuickAccessSelection(0, 1, 0)).toBe(0)
  })

  it('shows only the unlock request while locked and never renders entry values', () => {
    const html = renderToStaticMarkup(<QuickAccessDialog locked entries={[entry]} />)
    expect(html).toContain('鍵ハブを開いて解錠してください')
    expect(getByRole(html, 'button', '鍵ハブの解錠画面を開く')).toBeTruthy()
    expect(html).not.toContain('試験用の入口')
    expect(html).not.toContain(secret)
    expect(html).not.toContain(identity)
  })

  it('shows the target title and only matching choices for desktop Auto-Type', () => {
    const matching = { ...entry, autoTypeRules: [{ id: 'desktop-rule', windowTitle: '*帳簿*', sequence: '{USERNAME}', enabled: true }] }
    const unrelated = { ...entry, id: 'other', title: '別の入口' }
    const html = renderToStaticMarkup(<QuickAccessDialog locked={false} entries={[matching, unrelated]} desktopAutoType={{
      target: { targetHwnd: '42', title: '月次帳簿', executableName: 'ledger.exe' },
      matches: [{ entry: matching, rule: matching.autoTypeRules[0]! }],
    }} />)
    expect(html).toContain('打ち込む先: 月次帳簿')
    expect(html).toContain('試験用の入口')
    expect(html).not.toContain('別の入口')
    expect(html).not.toContain(secret)
    expect(html).not.toContain(identity)
  })

  it('retains the desktop target while the person unlocks the vault', async () => {
    const target = { targetHwnd: '42', title: '月次帳簿', executableName: 'ledger.exe' }
    rememberDesktopAutoTypeTarget(target)

    await revealUnlockFromQuickAccess(true, clearPendingDesktopAutoTypeTarget)

    expect(readPendingDesktopAutoTypeTarget()).toEqual(target)
    await revealUnlockFromQuickAccess(false, clearPendingDesktopAutoTypeTarget)
    expect(readPendingDesktopAutoTypeTarget()).toBeNull()
  })

  it('leaves out a desktop Auto-Type match whose field reference cannot be resolved', () => {
    const rule = { id: 'desktop-ref-rule', windowTitle: '*帳簿*', sequence: '{PASSWORD}', enabled: true }
    const broken = { ...entry, id: 'broken-ref', title: '参照が切れた入口', autoTypeRules: [rule],
      fields: entry.fields.map(field => field.purpose === 'password' ? { ...field, value: `{REF:P@I:${crypto.randomUUID()}}` } : field) }
    const html = renderToStaticMarkup(<QuickAccessDialog locked={false} entries={[broken]} desktopAutoType={{
      target: { targetHwnd: '42', title: '月次帳簿', executableName: 'ledger.exe' },
      matches: [{ entry: broken, rule }],
    }} />)
    expect(html).not.toContain('参照が切れた入口')
    expect(html).toContain('項目名に合う項目はありません。')
  })

  it('explains the title and URL limit in the empty-result guidance', () => {
    const html = renderToStaticMarkup(<QuickAccessDialog locked={false} entries={[]} />)
    expect(html).toContain('小窓では項目名と URL だけを検索します')
    expect(html).toContain('title: と url:')
  })
})
