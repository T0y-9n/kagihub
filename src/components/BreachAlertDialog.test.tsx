import { renderToStaticMarkup } from 'react-dom/server'
import { expect, it } from 'vitest'
import { BreachAlertDialog } from './BreachAlertDialog'

// Rows as the security audit builds them: a path and the breaches of that site the password predates.
const rows = [
  { space: 'personal' as const, id: 'entry-a', path: '個人 / 仕事 / 試験サイト',
    breaches: [{ name: 'TrialBreach', title: '試験の流出', domain: 'trial-breach.test', breachDate: '2024-03-05', addedDate: '2024-04-01T00:00:00Z', passwords: true }] },
  { space: 'shared' as const, id: 'entry-b', path: '共有 / 会社 / 別の試験サイト',
    breaches: [{ name: 'OtherBreach', title: '別の流出', domain: 'other-breach.test', breachDate: '2023-11-20', addedDate: '2023-12-01T00:00:00Z', passwords: false }] },
]

it('urges the person to change the ID and password now, one row per login, with a way into each', () => {
  const html = renderToStaticMarkup(<BreachAlertDialog rows={rows} onOpenEntry={() => undefined} onClose={() => undefined} />)
  expect(html).toContain('role="alertdialog"')
  expect(html).toContain('流出が見つかりました')
  expect(html).toContain('ID とパスワードを今すぐ変えてください')
  expect(html).toContain('個人 / 仕事 / 試験サイト')
  expect(html).toContain('試験の流出（trial-breach.test）・2024/3/5 の流出・パスワードを含む')
  expect(html).toContain('別の流出（other-breach.test）・2023/11/20 の流出')
  expect(html.match(/変更へ進む/g)?.length).toBe(2)
  expect(html).toContain('あとで')
  // Where to turn it off, so the person is never stuck with it.
  expect(html).toContain('セキュリティの画面')
})

it('lets Escape put the notice off, the same as the later button', () => {
  const html = renderToStaticMarkup(<BreachAlertDialog rows={rows} onOpenEntry={() => undefined} onClose={() => undefined} />)
  expect(html).toMatch(/<button[^>]*data-escape-closes[^>]*>あとで/)
})
