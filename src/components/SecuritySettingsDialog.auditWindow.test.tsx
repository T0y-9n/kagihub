import { renderToStaticMarkup } from 'react-dom/server'
import { expect, it } from 'vitest'
import { SecuritySettingsDialog } from './SecuritySettingsDialog'

// A user asked (2026-12-07 14:40): settings first, and the findings
// (breaches, expiry, similar passwords, ...) in a window of their own.
const html = renderToStaticMarkup(<SecuritySettingsDialog entries={[]} value={5} onChange={() => {}}
  onOpenEntry={() => {}} onClose={() => {}} siteBreaches={{ list: null, fetching: false, failed: false, refresh: () => {} }} />)

function auditWindow(): string {
  const found = html.match(/<dialog class="modal vault-audit-dialog"[\s\S]*?<\/dialog>/u)?.[0]
  if (!found) throw new Error('金庫の点検の小窓がありません')
  return found
}

it('流出・期限・似たパスワードなどの点検は、別の小窓「金庫の点検」に入れる', () => {
  const audit = auditWindow()
  for (const kind of ['site-breach', 'item-expiry-audit', 'password-age', 'breach-check', 'unsecured-sites', 'password-audit', 'similar-passwords']) {
    expect(audit).toContain(`class="${kind}`)
  }
  expect(audit).toContain('aria-label="点検を閉じる"')
})

it('設定の画面には点検の中身を置かず、点数と開く釦だけを置く', () => {
  const settings = html.replace(auditWindow(), '')
  expect(settings).toContain('金庫の点検を開く')
  expect(settings).toContain('vault-safety-score')
  for (const kind of ['site-breach', 'password-age', 'similar-passwords']) expect(settings).not.toContain(`class="${kind}`)
  expect(settings).toContain('自動ロック')
})

it('設定には6区分の目次があり、初めは開け方と自動ロックだけを表示する', () => {
  expect(html).toContain('id="security-title">設定</h2>')
  expect(html).toContain('aria-label="設定の区分"')
  for (const title of ['開け方と自動ロック', 'もしもの備え', '点検と知らせ', '項目の扱い', '表示', 'つなぐ先']) {
    expect(html).toContain(`>${title}</button>`)
    expect(html).toContain(`>${title}</option>`)
  }
  expect(html).toMatch(/<section[^>]*id="settings-section-unlock"[^>]*>/u)
  expect(html).toMatch(/<section[^>]*id="settings-section-display"[^>]*hidden/u)
})

it('点検の先頭に流出・期限切れ・使い回し・弱いパスワードの件数を出す', () => {
  const audit = auditWindow()
  const overview = audit.match(/<nav[^>]*aria-label="点検の内訳"[\s\S]*?<\/nav>/u)?.[0]
  expect(overview).toBeDefined()
  for (const label of ['流出 未確認', '期限切れ 0件', '使い回し 0件', '弱いパスワード 0件']) {
    expect(overview).toContain(label)
  }
})
