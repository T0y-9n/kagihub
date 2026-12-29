import { renderToStaticMarkup } from 'react-dom/server'
import { expect, it } from 'vitest'
import { RecentlyDeletedDialog, RetentionShortenConfirm } from './RecentlyDeletedDialog'

it('shows deletion time, name and original group path without showing field values', () => {
  const html = renderToStaticMarkup(<RecentlyDeletedDialog rows={[{
    space: 'personal', entryId: 'entry-a', rootEntryId: 'entry-a', deletedAt: '2026-12-02T01:00:00.000Z', originalPath: '仕事 / Portal',
    snapshot: { id: 'entry-a', parentId: 'group-a', kind: 'login', title: 'Portal', urls: [], fields: [
      { id: 'secret-a', label: '秘密', purpose: 'secret', value: crypto.randomUUID(), sensitive: true, autofill: false },
    ], tags: [], favorite: false, createdAt: '2026-12-01T00:00:00.000Z', updatedAt: '2026-12-01T00:00:00.000Z', updatedByDeviceId: 'device-a', revision: 1 },
  }]} onRestore={() => undefined} onPurge={() => undefined} onClose={() => undefined} />)

  expect(html).toContain('最近削除した項目')
  expect(html).toContain('Portal')
  expect(html).toContain('仕事')
  expect(html).toContain('元に戻す')
  expect(html).toContain('すぐに完全に消す')
  expect(html).not.toContain('secret-a')
  // Each row's buttons say which item they act on, for a screen reader and for an AI reading the tree.
  expect(html).toContain('aria-label="「Portal」を元に戻す"')
  expect(html).toContain('aria-label="「Portal」をすぐに完全に消す"')
  expect(html).toContain('aria-labelledby="recently-deleted-title"')
  // The row buttons wear the app's button styles; plain buttons looked like a broken page at 1180 x 820.
  expect(html).toMatch(/<button[^>]*class="secondary"[^>]*aria-label="「Portal」を元に戻す"/)
  expect(html).toMatch(/<button[^>]*class="danger-quiet"[^>]*aria-label="「Portal」をすぐに完全に消す"/)
})

it('keeps every class the dialog uses defined in the stylesheet', async () => {
  const { readFileSync } = await import('node:fs')
  const css = readFileSync(new URL('../App.css', import.meta.url), 'utf8')
  for (const name of ['deleted-list', 'deleted-row']) expect(css).toMatch(new RegExp(`\\.${name}\\b`))
  const html = renderToStaticMarkup(<RecentlyDeletedDialog rows={[]} onRestore={() => undefined} onPurge={() => undefined} onClose={() => undefined} />)
  expect(html).toContain('class="empty-state"')
})

it('shows the personal retention as one choice inside the trash window and says the shared trash keeps 30 days', () => {
  const html = renderToStaticMarkup(<RecentlyDeletedDialog rows={[]} retention={90} onRetentionChange={() => undefined}
    onRestore={() => undefined} onPurge={() => undefined} onClose={() => undefined} />)
  expect(html).toContain('個人のごみ箱に残す日数')
  for (const label of ['7日', '30日', '90日', '1年', '消さない']) expect(html).toContain(`>${label}</option>`)
  expect(html).toMatch(/<option value="90" selected="">90日<\/option>/)
  expect(html).toContain('個人の項目は削除後90日間')
  expect(html).toContain('共有の項目は30日間')
})

it('says that nothing is removed automatically when set to never', () => {
  const html = renderToStaticMarkup(<RecentlyDeletedDialog rows={[]} retention="never" onRetentionChange={() => undefined}
    onRestore={() => undefined} onPurge={() => undefined} onClose={() => undefined} />)
  expect(html).toContain('個人の項目は自動では消えません')
})

it('asks before a shorter retention removes items, naming how many and that they cannot come back', () => {
  const html = renderToStaticMarkup(<RetentionShortenConfirm count={3} retention={7} onConfirm={() => undefined} onCancel={() => undefined} />)
  expect(html).toContain('3件が消えます')
  expect(html).toContain('元に戻せません')
  expect(html).toContain('7日に変えて消す')
  expect(html).toContain('やめる')
  expect(html).toContain('role="alertdialog"')
})
