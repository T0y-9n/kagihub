import { describe, expect, it } from 'vitest'
import { draftToEntry } from '../features/vault/entryDraft'
import { candidatesForPending, publicHandoffChoices, shouldAutoDeliverHandoff } from './desktopAppHandoff'

describe('mail provisioning candidate scopes', () => {
  it('requires human approval for provisioning even when only one candidate and an identified app remain', () => {
    const appIdentity = { path: 'fixture-mailer.exe', sha256: 'a'.repeat(64) }
    expect(shouldAutoDeliverHandoff({ appId: 'mail-thunder', purpose: 'mail_account_provision', appIdentity },
      [{ credential: { id: 'entry', title: 'Fixture', path: 'Fixture', username: '', password: 'fixture-only' } }], [])).toBe(false)
  })

  it('keeps the API selector bound to the provider origin even when the caller suggests a different host', () => {
    const address = ['fixture', 'example.test'].join('@')
    const request = { handoffId: 'h'.repeat(43), appId: 'mail-thunder', displayName: 'Mail-Thunder',
      requestId: 'fixture-request', purpose: 'mail_account_provision', expiresAt: Date.now() + 60000,
      match: { email: address, hosts: ['example.test'] }, apiMatch: { email: '', hosts: ['other.test'] } }
    const login = (title: string, username: string, url: string) => draftToEntry({
      kind: 'login', title, username, password: 'fixture-only', url, space: 'personal',
      parentId: null, description: '', ownerLabel: '', environment: 'local', tags: '', favorite: false,
    })
    const entries = [login('メール項目', address, ''), login('プロバイダーの鍵', '', 'https://api.xserver.ne.jp'),
      login('別の鍵', '', 'https://other.test')]
    const found = candidatesForPending(entries, request)
    expect(found).not.toBeNull()
    const choices = publicHandoffChoices(found!.handoff, found!.candidates)
    expect(choices.candidates.map(item => item.title)).toEqual(['メール項目'])
    expect(choices.apiCandidates).toEqual([])
    expect(candidatesForPending(entries, { ...request, appId: 'another-app' })?.candidates).toHaveLength(found!.candidates.length)
    expect(candidatesForPending(entries, { ...request, match: { ...request.match, email: '' } })).toBeNull()
  })
})
