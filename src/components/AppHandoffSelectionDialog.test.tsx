import { renderToStaticMarkup } from 'react-dom/server'
import { describe, expect, it } from 'vitest'
import { AppHandoffSelectionDialog } from './AppHandoffSelectionDialog'

describe('AppHandoffSelectionDialog', () => {
  it('keeps both provisioning choices visible and disables approval when the API key is missing', () => {
    const html = renderToStaticMarkup(<AppHandoffSelectionDialog selection={{
      handoffId: 'fixture-handoff', selectionId: 'fixture-selection', displayName: 'Mail-Thunder',
      expiresAt: Date.now() + 10000, changedAfterDisplay: false,
      candidates: [{ id: 'mailbox-id', title: 'メール', path: '個人 / メール' }], apiCandidates: [],
    }} onSelect={() => undefined} />)
    expect(html).toContain('name="mailbox"')
    expect(html).toContain('name="api"')
    expect(html).toContain('該当する項目がありません')
    expect(html).toMatch(/<button[^>]*disabled/u)
    expect(html).not.toContain('mailbox-id')
  })

  it('warns that the executable is not the one that was allowed before, and shows both', () => {
    const selection = { handoffId: 'h', selectionId: 's', displayName: 'Mail-Thunder', expiresAt: Date.now() + 10_000,
      changedAfterDisplay: false, candidates: [{ id: 'c', title: 'メール', path: '個人 / メール' }] }
    const changed = renderToStaticMarkup(<AppHandoffSelectionDialog onSelect={() => undefined}
      selection={{ ...selection, changedExecutable: { before: 'C:/Old/App.exe · bbbbbbbb', now: 'C:/New/App.exe · aaaaaaaa' } }} />)
    expect(changed).toContain('role="alert"')
    expect(changed).toContain('C:/Old/App.exe · bbbbbbbb')
    expect(changed).toContain('C:/New/App.exe · aaaaaaaa')
    expect(renderToStaticMarkup(<AppHandoffSelectionDialog selection={selection} onSelect={() => undefined} />)).not.toContain('role="alert"')
  })

  it('shows only item names and paths, never candidate identifiers', () => {
    const html = renderToStaticMarkup(<AppHandoffSelectionDialog selection={{
      handoffId: 'handoff-generated-for-test',
      selectionId: 'selection-generated-for-test',
      displayName: 'Mail-Thunder',
      expiresAt: Date.now() + 10_000,
      changedAfterDisplay: false,
      candidates: [{ id: 'credential-internal-id', title: '個人メール', path: '個人 / メール / Mail-Thunder' }],
    }} onSelect={() => undefined} onDismiss={() => undefined} />)

    // Without a way out, the request stays over the whole app until it expires.
    expect(html).toContain('>閉じる</button>')
    expect(html).toContain('Mail-Thunderへ渡す項目を選んでください')
    expect(html).toContain('個人メール')
    expect(html).toContain('個人 / メール / Mail-Thunder')
    expect(html).toContain('IDとパスワードは表示しません')
    expect(html).not.toContain('credential-internal-id')
    expect(html).not.toContain('handoff-generated-for-test')
  })
})
