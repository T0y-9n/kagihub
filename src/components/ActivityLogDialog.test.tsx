import { readFileSync } from 'node:fs'
import { renderToStaticMarkup } from 'react-dom/server'
import { expect, it } from 'vitest'
import type { ActivityRecord } from '../features/vault/activityLog'
import { ActivityClearConfirm, ActivityLogDialog } from './ActivityLogDialog'
import { SecuritySettingsDialog } from './SecuritySettingsDialog'

const rows: ActivityRecord[] = [
  { id: 'r1', at: '2026-12-02T01:00:00.000Z', kind: 'copy', space: 'shared', entryId: 'here', entryTitle: '共有の窓口', field: 'password' },
  { id: 'r2', at: '2026-12-02T00:30:00.000Z', kind: 'delete', space: 'personal', entryId: 'gone', entryTitle: '消した項目' },
  { id: 'r3', at: '2026-12-02T00:10:00.000Z', kind: 'unlock' },
  { id: 'r4', at: '2026-12-01T23:00:00.000Z', kind: 'import', space: 'personal', count: 12 },
]

function render(extra: Partial<Parameters<typeof ActivityLogDialog>[0]> = {}) {
  return renderToStaticMarkup(<ActivityLogDialog rows={rows} canOpen={(space, id) => space === 'shared' && id === 'here'}
    onOpenEntry={() => undefined} onClear={() => undefined} onClose={() => undefined} {...extra} />)
}

it('shows time, kind, space and the item name of each row in Japanese', () => {
  const html = render()
  expect(html).toContain('操作の記録')
  expect(html).toContain('共有の窓口')
  expect(html).toContain('パスワードをコピー')
  expect(html).toContain('削除')
  expect(html).toContain('解錠')
  expect(html).toContain('取り込み（12件）')
  expect(html).toContain('共有')
  expect(html).toContain('個人')
  expect(html).toContain('aria-labelledby="activity-log-title"')
})

it('offers a jump only for an item that still exists', () => {
  const html = render()
  expect(html).toMatch(/<button[^>]*aria-label="「共有の窓口」を開く"/)
  expect(html).not.toContain('「消した項目」を開く')
  expect(html).toContain('消した項目')
})

it('has filters for the day range and the kind of action', () => {
  const html = render()
  expect(html).toMatch(/<input[^>]*type="date"[^>]*aria-label="この日から"/)
  expect(html).toMatch(/<input[^>]*type="date"[^>]*aria-label="この日まで"/)
  expect(html).toMatch(/<select[^>]*aria-label="操作の種類"/)
  expect(html).toContain('>すべての操作</option>')
  expect(html).toContain('>コピー</option>')
})

it('does not clear at the first press: it asks first and says it cannot be undone', () => {
  const html = render()
  expect(html).toContain('記録を消す')
  expect(html).not.toContain('role="alertdialog"')
  const confirm = renderToStaticMarkup(<ActivityClearConfirm count={4} onConfirm={() => undefined} onCancel={() => undefined} />)
  expect(confirm).toContain('role="alertdialog"')
  expect(confirm).toContain('4件')
  expect(confirm).toContain('元に戻せません')
  expect(confirm).toContain('やめる')
})

it('shows an empty state when nothing is recorded', () => {
  const html = renderToStaticMarkup(<ActivityLogDialog rows={[]} canOpen={() => false} onOpenEntry={() => undefined} onClear={() => undefined} onClose={() => undefined} />)
  expect(html).toContain('class="empty-state"')
  expect(html).toContain('記録はまだありません')
})

it('keeps every class the dialog uses defined in the stylesheet, with a scrolling list for 1180 x 820', () => {
  const css = readFileSync(new URL('../App.css', import.meta.url), 'utf8')
  for (const name of ['activity-log-filters', 'activity-log-list', 'activity-log-row']) expect(css).toMatch(new RegExp(`\\.${name}\\b`))
  expect(css).toMatch(/\.activity-log-list\s*\{[^}]*overflow-y:\s*auto/)
  expect(css).toMatch(/\.activity-log-list\s*\{[^}]*max-height:/)
})

it('is opened from the security settings window, not from a new button on the bars', () => {
  const html = renderToStaticMarkup(<SecuritySettingsDialog entries={[]} value={5} onActivityLogRequest={() => undefined}
    onOpenEntry={() => undefined} onChange={() => undefined} onClose={() => undefined} />)
  expect(html).toContain('操作の記録を見る')
  const app = readFileSync(new URL('../App.tsx', import.meta.url), 'utf8')
  expect(app).toContain('<ActivityLogDialog')
  const quickActions = app.slice(app.indexOf('<aside className="quick-actions"'), app.indexOf('</aside>', app.indexOf('<aside className="quick-actions"')))
  expect(quickActions).not.toContain('操作の記録')
})

it('shows locally recorded first sync trust without displaying its payload hash', () => {
  const html = render({
    initialTrust: {
      shared: { revision: 12, payloadHash: 'test-payload-hash', recordedAt: '2026-12-02T01:30:00.000Z' },
    },
  })
  expect(html).toContain('同期の監査記録')
  expect(html).toContain('共有の金庫を初めて同期しました。サーバーの版（12）を基準として覚えています。')
  expect(html).toContain('dateTime="2026-12-02T01:30:00.000Z"')
  expect(html).not.toContain('test-payload-hash')
  expect(render()).not.toContain('同期の監査記録')
})
