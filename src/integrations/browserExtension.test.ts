import { describe, expect, it } from 'vitest'
import type { VaultEntry } from '../features/vault/types'
import { applyRecordedMacros, applyRotationRecords, buildExtensionCredentials, buildExtensionFillItems, getBrowserExtensionId, parsePairedApp, pendingPasswordFieldId, pullPairedApps, revokePairedApp, setExtensionEquivalentDomains, type RecordedMacroProposal, type RotationRecord } from './browserExtension'
import { EMPTY_EQUIVALENT_DOMAIN_SETTINGS, resolveEquivalentDomainGroups } from '../core/equivalentDomains'
import { generateMailboxPassword } from '../../extension/password-rotation.js'

function entry(partial: Partial<VaultEntry> & Pick<VaultEntry, 'id' | 'title' | 'space'>): VaultEntry {
  return {
    parentId: null,
    kind: 'login',
    description: '',
    environment: 'cloud',
    ownerLabel: '',
    url: '',
    fields: [],
    tags: [],
    favorite: false,
    updatedAt: '2026-08-14T00:00:00.000Z',
    ...partial,
  }
}

describe('browser extension session contract', () => {
  it('projects sign-in-with metadata without sending the linked entry id or credential values', () => {
    const account = entry({ id: 'account', title: '仕事用 Google', space: 'personal' })
    const usernameValue = crypto.randomUUID()
    const secretValue = crypto.randomUUID()
    const [credential] = buildExtensionCredentials([
      account,
      entry({
        id: 'service', title: '文書サービス', space: 'personal', url: 'https://docs.example.test/login',
        signInWith: { provider: 'google', accountEntryId: account.id },
        fields: [
          { id: 'u', label: 'ID', purpose: 'username', value: usernameValue, sensitive: false, autofill: true },
          { id: 'p', label: '秘密', purpose: 'password', value: secretValue, sensitive: true, autofill: true },
        ],
      }),
    ])

    expect(credential.signInWith).toEqual({ provider: 'google', accountLabel: account.title })
    expect(credential.username).toBe('')
    expect(credential.password).toBe('')
    expect(credential.signInWith).not.toHaveProperty('accountEntryId')
    expect(JSON.stringify(credential)).not.toContain(usernameValue)
    expect(JSON.stringify(credential)).not.toContain(secretValue)
  })

  it('bounds a linked account title before the extension validates the session', async () => {
    const account = entry({ id: 'account-long', title: '会'.repeat(201), space: 'personal' })
    const [credential] = buildExtensionCredentials([
      account,
      entry({
        id: 'service-long', title: '文書サービス', space: 'personal', url: 'https://docs.example.test/login',
        signInWith: { provider: 'google', accountEntryId: account.id },
      }),
    ])
    const security = await import('../../extension/security.js') as unknown as { validateCredential(value: unknown): unknown }

    expect(credential.signInWith?.accountLabel).toBe(account.title.slice(0, 200))
    expect(security.validateCredential(credential)).not.toBeNull()
  })

  it('excludes archived logins and includes them again after restore', () => {
    const archived = entry({ id: 'archived', title: '保管済み', space: 'personal', url: 'https://archive.example.test' })
    expect(buildExtensionCredentials([{ ...archived, archived: true }])).toEqual([])
    expect(buildExtensionCredentials([{ ...archived, archived: false }]).map(item => item.id)).toEqual([archived.id])
  })

  it('keeps entries marked never outside the browser session', () => {
    const hidden = entry({
      id: 'hidden-in-browser', title: '管理画面', space: 'personal', url: 'https://vault.example.test/login',
      browserFill: { mode: 'never' },
    })

    expect(buildExtensionCredentials([hidden])).toEqual([])
  })

  it('projects exact-host matching through the extension boundary without any submit flag', async () => {
    // A vault written by an earlier build may still hold autoSubmit; it must not reach the extension.
    const storedByEarlierBuild = { mode: 'exactHost' as const, autoSubmit: true }
    const [credential] = buildExtensionCredentials([entry({
      id: 'exact-host', title: '管理画面', space: 'personal', url: 'https://vault.example.test/login',
      browserFill: storedByEarlierBuild,
    })])
    const security = await import('../../extension/security.js') as unknown as { validateCredential(value: unknown): unknown }

    expect(credential.browserFill).toEqual({ mode: 'exactHost' })
    expect(security.validateCredential(credential)).toMatchObject({ browserFill: { mode: 'exactHost' } })
    expect(security.validateCredential({ ...credential, browserFill: storedByEarlierBuild })).toBeNull()
  })

  it('sends only the additional fields marked for sites, as label and value', () => {
    const pin = crypto.randomUUID().slice(0, 4)
    const code = crypto.randomUUID()
    const [credential] = buildExtensionCredentials([entry({
      id: 'bank', title: '信金', space: 'personal', url: 'https://bank.example.test/login',
      fields: [
        { id: 'u', label: 'ログインID', purpose: 'username', value: 'owner', sensitive: false, autofill: true },
        { id: 'p', label: 'パスワード', purpose: 'password', value: crypto.randomUUID(), sensitive: true, autofill: true },
        { id: 'm', label: 'メールアドレス', purpose: 'email', value: 'owner@example.test', sensitive: false, autofill: true },
        { id: 'o', label: '確認コード', purpose: 'otp-secret', value: '', sensitive: true, autofill: true },
        { id: 'pin', label: 'PIN・暗証番号', purpose: 'secret', value: pin, sensitive: true, autofill: true },
        { id: 'c', label: '確認番号', purpose: 'secret', value: code, sensitive: true, autofill: true },
        { id: 'memo', label: '秘密の質問の答え', purpose: 'secret', value: crypto.randomUUID(), sensitive: true, autofill: false },
        { id: 'empty', label: '第二暗証', purpose: 'secret', value: '', sensitive: true, autofill: true },
      ],
    })])
    expect(credential.extraFields).toEqual([{ label: 'PIN・暗証番号', value: pin }, { label: '確認番号', value: code }])
  })

  it('sends an explicit space instead of making the extension infer it from the Japanese path', () => {
    const entries: VaultEntry[] = [
      entry({ id: 'group', title: '顧客A', space: 'personal', kind: 'group' }),
      entry({
        id: 'login',
        parentId: 'group',
        title: 'n8n',
        space: 'personal',
        url: 'https://n8n.example.test/login',
        fields: [
          { id: 'u', label: 'ID', purpose: 'username', value: 'owner', sensitive: false, autofill: true },
          { id: 'p', label: 'パスワード', purpose: 'password', value: 'secret', sensitive: true, autofill: true },
        ],
      }),
    ]

    expect(buildExtensionCredentials(entries)).toEqual([{
      id: 'login',
      title: 'n8n',
      space: 'personal',
      path: '個人 / 顧客A / n8n',
      username: 'owner',
      password: 'secret',
      urls: ['https://n8n.example.test/login'],
      autoTypeRules: [],
      totp: '',
      idpOrigins: [],
      searchMetadata: { title: 'n8n', aliases: [], purpose: '', hosts: ['n8n.example.test'] },
      searchHints: ['n8n', '個人 / 顧客a / n8n', 'https://n8n.example.test/login', 'https://n8n.example.test', 'n8n.example.test', 'owner', '個人', '顧客a'],
    }])
  })

  it('projects a URL-less password entry for app unlock without indexing secret fields', () => {
    const credentials = buildExtensionCredentials([
      entry({
        id: 'desktop-app', title: 'Desktop App', space: 'personal', tags: ['PC-PRIME-CORE'],
        fields: [
          { id: 'account', label: 'アカウント', purpose: 'account-id', value: 'profile-a', sensitive: false, autofill: true },
          { id: 'password', label: 'パスワード', purpose: 'password', value: 'secret-never-index', sensitive: true, autofill: true },
          { id: 'otp', label: 'TOTP', purpose: 'otp-secret', value: 'otp-never-index', sensitive: true, autofill: true },
          { id: 'hidden', label: '非公開メモ', purpose: 'text', value: 'private-never-index', sensitive: true, autofill: false },
        ],
      }),
    ])
    expect(credentials).toHaveLength(1)
    expect(credentials[0]!.urls).toEqual([])
    expect(credentials[0]!.searchHints).toEqual(expect.arrayContaining(['desktop app', 'pc-prime-core', 'profile-a']))
    expect(JSON.stringify(credentials[0]!.searchHints)).not.toContain('secret-never-index')
    expect(JSON.stringify(credentials[0]!.searchHints)).not.toContain('otp-never-index')
    expect(JSON.stringify(credentials[0]!.searchHints)).not.toContain('private-never-index')
  })

  it('resolves encrypted rules through the core validator before sending the extension session', () => {
    const candidate = entry({
      id: 'login', title: 'Portal', space: 'shared', url: 'https://portal.example/service',
      urlRules: [{ id: 'scope', url: 'https://portal.example/service', mode: 'path-prefix' }],
      fields: [
        { id: 'u', label: 'ID', purpose: 'username', value: 'user', sensitive: false, autofill: true },
        { id: 'p', label: 'PW', purpose: 'password', value: 'pw', sensitive: true, autofill: true },
      ],
      autoTypeRules: [{ id: 'macro', urlRuleId: 'scope', sequence: '{USERNAME}{TAB}{PASSWORD}', enabled: true }],
    })
    expect(buildExtensionCredentials([candidate])[0]!.autoTypeRules).toEqual([{
      id: 'macro', urlRuleId: 'scope', sequence: '{USERNAME}{TAB}{PASSWORD}', enabled: true,
      scopeUrl: 'https://portal.example/service', scopeMode: 'path-prefix',
    }])
  })

  it('keeps desktop-only window rules out of the browser extension session', () => {
    const candidate = entry({
      id: 'desktop-only', title: 'Desktop', space: 'personal', url: '',
      fields: [
        { id: 'u', label: 'ID', purpose: 'username', value: 'local-user', sensitive: false, autofill: true },
        { id: 'p', label: '鍵', purpose: 'password', value: 'local-key', sensitive: true, autofill: true },
      ],
      autoTypeRules: [{ id: 'desktop-rule', windowTitle: '*Ledger*', sequence: '{USERNAME}{TAB}{PASSWORD}', enabled: true }],
    })
    expect(buildExtensionCredentials([candidate])[0]!.autoTypeRules).toEqual([])
  })

  it('the extension accepts every credential the vault sends, so one URL-less password does not block the whole session', async () => {
    // The extension used to reject the complete KV_SYNC_SESSION when any credential had no URL
    // (validateCredential → null → INVALID_CREDENTIAL), which surfaced as "the extension didn't accept the
    // session" for a real vault holding a password-only login (sent on purpose for app unlock) next to
    // ordinary site logins.
    const site = entry({
      id: 'site', title: 'Portal', space: 'personal', url: 'https://portal.example/login',
      fields: [{ id: 'p', label: 'PW', purpose: 'password', value: crypto.randomUUID(), sensitive: true, autofill: true }],
    })
    const passwordOnly = entry({
      id: 'wifi', title: '事務所の Wi-Fi', space: 'shared', url: '',
      fields: [{ id: 'p', label: 'PW', purpose: 'password', value: crypto.randomUUID(), sensitive: true, autofill: true }],
    })
    const security = await import('../../extension/security.js') as unknown as { validateCredential(value: unknown): unknown }

    const credentials = buildExtensionCredentials([site, passwordOnly])

    expect(credentials.map(item => item.id)).toEqual(['site', 'wifi'])
    expect(credentials.every(item => security.validateCredential(item) !== null)).toBe(true)
    // A URL-less credential is kept for app unlock but never offered to a page: it has no origin to match.
    const passwordOnlyCredential = credentials.find(item => item.id === 'wifi')!
    expect((security as unknown as { sanitizeCredentialMetadata(value: unknown): { origins: string[] } })
      .sanitizeCredentialMetadata(security.validateCredential(passwordOnlyCredential)).origins).toEqual([])
  })

  it('the extension accepts entries whose title, folder path or sign-in values are longer than its limits', async () => {
    // Titles and folder names are never length-checked on save or import (a CSV row can carry a whole sentence), and
    // the extension refuses the complete session over one over-long credential.
    const folder = entry({ id: 'folder', kind: 'group', title: 'f'.repeat(1200), space: 'personal', url: '' })
    const long = entry({
      id: 'long', title: '長'.repeat(300), parentId: 'folder', space: 'personal', url: 'https://portal.example/login',
      fields: [
        { id: 'u', label: 'ID', purpose: 'username', value: 'owner', sensitive: false, autofill: true },
        { id: 'p', label: 'PW', purpose: 'password', value: crypto.randomUUID(), sensitive: true, autofill: true },
      ],
    })
    const tooLongUser = entry({
      id: 'user', title: 'User', space: 'personal', url: 'https://portal.example/login',
      fields: [{ id: 'u', label: 'ID', purpose: 'username', value: 'u'.repeat(2001), sensitive: false, autofill: true }],
    })
    const tooLongSecret = entry({
      id: 'secret', title: 'Secret', space: 'personal', url: 'https://portal.example/login',
      fields: [{ id: 'p', label: 'PW', purpose: 'password', value: 'p'.repeat(10_001), sensitive: true, autofill: true }],
    })
    const security = await import('../../extension/security.js') as unknown as { validateCredential(value: unknown): unknown }

    const credentials = buildExtensionCredentials([folder, long, tooLongUser, tooLongSecret])

    expect(credentials.every(item => security.validateCredential(item) !== null)).toBe(true)
    // Sign-in values the extension cannot carry stay in the vault rather than being cut short.
    expect(credentials.map(item => item.id)).toEqual(['long'])
  })

  it('every card and address item sent passes the extension check, even in a long-named folder', async () => {
    // The extension refuses the complete session over one fill item whose title or folder path is over its limit.
    const folder = entry({ id: 'folder', kind: 'group', title: 'f'.repeat(1200), space: 'personal', url: '' })
    const card = entry({
      id: 'card', kind: 'card', title: 'カ'.repeat(300), parentId: 'folder', space: 'personal',
      fields: [{ id: 'n', label: 'カード番号', purpose: 'card-number', value: '4111111111111111', sensitive: true, autofill: true }],
    })
    const fillItem = await import('../../extension/security.js') as unknown as { validateFillItem(value: unknown): unknown }

    const items = buildExtensionFillItems([folder, card])

    expect(items.map(item => item.id)).toEqual(['card'])
    expect(items.every(item => fillItem.validateFillItem(item) !== null)).toBe(true)
  })

  it('holds back only the login the extension would refuse, so the rest of the session is still accepted', async () => {
    // Any rule of the extension the vault does not mirror (here the 100-character id limit) must not reject the session.
    const ok = entry({
      id: 'ok', title: 'Portal', space: 'personal', url: 'https://portal.example/login',
      fields: [{ id: 'p', label: 'PW', purpose: 'password', value: crypto.randomUUID(), sensitive: true, autofill: true }],
    })
    const refused = entry({
      id: 'x'.repeat(101), title: 'Imported', space: 'personal', url: 'https://portal.example/login',
      fields: [{ id: 'p', label: 'PW', purpose: 'password', value: crypto.randomUUID(), sensitive: true, autofill: true }],
    })
    const security = await import('../../extension/security.js') as unknown as { validateCredential(value: unknown): unknown }

    const credentials = buildExtensionCredentials([ok, refused])

    expect(credentials.map(item => item.id)).toEqual(['ok'])
    expect(credentials.every(item => security.validateCredential(item) !== null)).toBe(true)
  })

  it('drops the complete rule set when the encrypted declaration is invalid', () => {
    const candidate = entry({
      id: 'login', title: 'Portal', space: 'shared', url: 'https://portal.example/login',
      urlRules: [{ id: 'scope', url: 'https://portal.example/login', mode: 'exact' }],
      fields: [{ id: 'p', label: 'PW', purpose: 'password', value: 'pw', sensitive: true, autofill: true }],
      autoTypeRules: [{ id: 'macro', urlRuleId: 'scope', sequence: '{PASSWORD}{CLICK}', enabled: true }],
    })
    expect(buildExtensionCredentials([candidate])[0]!.autoTypeRules).toEqual([])
  })

  it('passes the canonical TOTP URI, IdP origins, and a multi-stage rule to the extension session', () => {
    const candidate = entry({
      id: 'login', title: 'Google Workspace', space: 'shared', url: 'https://mail.example.test/login',
      urlRules: [{ id: 'scope', url: 'https://mail.example.test/login', mode: 'exact' }],
      idpOrigins: ['https://accounts.google.com/', 'https://accounts.google.com'],
      fields: [
        { id: 'u', label: 'ID', purpose: 'username', value: 'user', sensitive: false, autofill: true },
        { id: 'p', label: 'PW', purpose: 'password', value: 'pw', sensitive: true, autofill: true },
        { id: 'o', label: 'TOTP', purpose: 'otp-secret', value: 'otpauth://totp/x?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ', sensitive: true, autofill: true },
      ],
      autoTypeRules: [{ id: 'macro', urlRuleId: 'scope', sequence: '{USERNAME}{ENTER}{PASSWORD}{ENTER}{TOTP}{ENTER}', enabled: true }],
    })
    const built = buildExtensionCredentials([candidate])[0]!
    expect(built.totp).toBe('otpauth://totp/x?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&algorithm=SHA1&digits=6&period=30')
    expect(built.idpOrigins).toEqual(['https://accounts.google.com'])
    expect(built.autoTypeRules).toHaveLength(1)
    expect(built.autoTypeRules[0]!.sequence).toBe('{USERNAME}{ENTER}{PASSWORD}{ENTER}{TOTP}{ENTER}')
  })

  it('keeps the Steam encoder in the TOTP URI sent to the extension', () => {
    const candidate = entry({
      id: 'steam', title: 'Steam', space: 'personal', url: 'https://steam.example.test/login',
      fields: [{
        id: 'steam-otp', label: 'TOTP', purpose: 'otp-secret',
        value: 'otpauth://totp/Steam:test?secret=63BEDWCQZKTQWPESARIERL5DTTQFCJTK&issuer=Steam&encoder=steam',
        sensitive: true, autofill: true,
      }],
    })

    expect(buildExtensionCredentials([candidate])[0]!.totp)
      .toBe('otpauth://totp/Steam%3Atest?secret=63BEDWCQZKTQWPESARIERL5DTTQFCJTK&issuer=Steam&algorithm=SHA1&digits=5&period=30&encoder=steam')
  })

  it('drops an unparsable TOTP value instead of sending it to the extension', () => {
    const candidate = entry({
      id: 'login', title: 'Portal', space: 'shared', url: 'https://portal.example/login',
      fields: [{ id: 'o', label: 'TOTP', purpose: 'otp-secret', value: 'not base32!', sensitive: true, autofill: true }],
    })
    expect(buildExtensionCredentials([candidate])[0]!.totp).toBe('')
  })
})

describe('browser extension url candidates', () => {
  it('includes every urlRules URL (KeePass extra URLs) so the extension can match them, primary first and deduplicated', () => {
    const candidate = entry({
      id: 'login', title: 'Portal', space: 'shared', url: 'https://portal.example/login',
      urlRules: [
        { id: 'primary', url: 'https://portal.example/login', mode: 'exact' },
        { id: 'alt', url: 'https://sso.example/start', mode: 'path-prefix' },
        { id: 'dup', url: 'https://portal.example/login', mode: 'exact' },
      ],
      fields: [{ id: 'p', label: 'PW', purpose: 'password', value: 'pw', sensitive: true, autofill: true }],
    })
    expect(buildExtensionCredentials([candidate])[0]!.urls).toEqual(['https://portal.example/login', 'https://sso.example/start'])
  })
})

describe('browser extension equivalent domains', () => {
  const groups = resolveEquivalentDomainGroups(EMPTY_EQUIVALENT_DOMAIN_SETTINGS)
  const apple = (mode: 'host' | 'exact') => entry({
    id: `apple-${mode}`, title: 'Apple ID', space: 'personal', url: 'https://appleid.apple.com/',
    urlRules: [{ id: 'r', url: 'https://appleid.apple.com/', mode }],
    fields: [{ id: 'p', label: 'PW', purpose: 'password', value: 'pw', sensitive: true, autofill: true }],
  })

  it('sends the equivalent hosts of a host rule, and the extension keeps them and offers the entry on icloud.com', async () => {
    const { validateCredential } = await import('../../extension/security.js')
    const { equivalentHostMatches } = await import('../../extension/equivalent-domains.js')
    const [credential] = buildExtensionCredentials([apple('host')], undefined, groups)
    expect(credential!.equivalentHosts).toEqual(['icloud.com', 'me.com'])
    const accepted = validateCredential(credential)
    expect(accepted?.equivalentHosts).toEqual(['icloud.com', 'me.com'])
    expect(equivalentHostMatches('https://www.icloud.com/', accepted!.equivalentHosts)).toBe(true)
  })

  it('sends nothing for an exact rule or when no groups are given, so the credential keeps its old shape', () => {
    expect('equivalentHosts' in buildExtensionCredentials([apple('exact')], undefined, groups)[0]!).toBe(false)
    expect('equivalentHosts' in buildExtensionCredentials([apple('host')])[0]!).toBe(false)
  })

  it('uses the groups the app set for the open vault when none are passed, and forgets them on reset', () => {
    setExtensionEquivalentDomains(groups)
    try { expect(buildExtensionCredentials([apple('host')])[0]!.equivalentHosts).toEqual(['icloud.com', 'me.com']) }
    finally { setExtensionEquivalentDomains([]) }
    expect('equivalentHosts' in buildExtensionCredentials([apple('host')])[0]!).toBe(false)
  })
})

describe('recorded Auto-Type macro proposals (extension popup -> PWA)', () => {
  const proposal = (partial: Partial<RecordedMacroProposal> = {}): RecordedMacroProposal => ({
    proposalId: 'p-0123456789abcdef', entryId: 'login', title: 'Portal', scopeUrl: 'https://portal.example/login', scopeMode: 'exact',
    sequence: '{USERNAME}{NEXT}{PASSWORD}{ENTER}', idpOrigins: [], recordedAt: 1_700_000_000_000, ...partial,
  })
  const login = () => entry({
    id: 'login', title: 'Portal', space: 'shared', url: 'https://portal.example/login',
    fields: [
      { id: 'u', label: 'ID', purpose: 'username', value: 'owner', sensitive: false, autofill: true },
      { id: 'p', label: 'PW', purpose: 'password', value: 'pw', sensitive: true, autofill: true },
    ],
  })

  it('attaches the recorded rule to the chosen entry via its primary URL rule and the extension receives it', () => {
    const result = applyRecordedMacros([login()], [proposal()], { now: '2026-08-23T00:00:00.000Z' })
    expect(result.rejected).toEqual([])
    expect(result.applied).toHaveLength(1)
    const saved = result.entries[0]!
    expect(saved.urlRules).toEqual([{ id: 'primary-login', url: 'https://portal.example/login', mode: 'exact' }])
    expect(saved.autoTypeRules).toEqual([{ id: 'rec-p-0123456789', urlRuleId: 'primary-login', sequence: '{USERNAME}{NEXT}{PASSWORD}{ENTER}', enabled: true }])
    expect(saved.updatedAt).toBe('2026-08-23T00:00:00.000Z')
    expect(buildExtensionCredentials(result.entries)[0]!.autoTypeRules).toEqual([
      { id: 'rec-p-0123456789', urlRuleId: 'primary-login', sequence: '{USERNAME}{NEXT}{PASSWORD}{ENTER}', enabled: true, scopeUrl: 'https://portal.example/login', scopeMode: 'exact' },
    ])
  })

  it('replaces an existing rule for the same scope, adds a URL rule for another scope, and unions IdP origins', () => {
    const first = applyRecordedMacros([login()], [proposal({ sequence: '{USERNAME}{TAB}{PASSWORD}' })]).entries
    const second = applyRecordedMacros(first, [proposal({ proposalId: 'p-second000000000', idpOrigins: ['https://accounts.idp.example'] })]).entries
    expect(second[0]!.autoTypeRules).toEqual([{ id: 'rec-p-second0000', urlRuleId: 'primary-login', sequence: '{USERNAME}{NEXT}{PASSWORD}{ENTER}', enabled: true }])
    expect(second[0]!.idpOrigins).toEqual(['https://accounts.idp.example'])
    const third = applyRecordedMacros(second, [proposal({ proposalId: 'p-third0000000000', scopeUrl: 'https://portal.example/admin/login', idpOrigins: ['https://accounts.idp.example'] })]).entries
    expect(third[0]!.urlRules).toEqual([
      { id: 'primary-login', url: 'https://portal.example/login', mode: 'exact' },
      { id: 'rec-url-p-third00000', url: 'https://portal.example/admin/login', mode: 'exact' },
    ])
    expect(third[0]!.autoTypeRules?.map((rule) => rule.urlRuleId)).toEqual(['primary-login', 'rec-url-p-third00000'])
    expect(third[0]!.idpOrigins).toEqual(['https://accounts.idp.example'])
    expect(buildExtensionCredentials(third)[0]!.autoTypeRules).toHaveLength(2)
  })

  it('creates a new login entry with empty credential fields (and an otp-secret field for {TOTP}) when no entry was chosen', () => {
    const result = applyRecordedMacros([], [proposal({ entryId: null, title: '', sequence: '{USERNAME}{NEXT}{PASSWORD}{NEXT}{TOTP}{ENTER}' })], { space: 'personal' })
    expect(result.applied).toHaveLength(1)
    const created = result.entries[0]!
    expect(created.kind).toBe('login')
    expect(created.space).toBe('personal')
    expect(created.title).toBe('portal.example')
    expect(created.url).toBe('https://portal.example/login')
    expect(created.fields.map((field) => [field.purpose, field.value])).toEqual([['username', ''], ['password', ''], ['otp-secret', '']])
    expect(created.autoTypeRules).toHaveLength(1)
    expect(buildExtensionCredentials(result.entries)[0]!.autoTypeRules).toHaveLength(1)
  })

  it('preserves the single created entry if the saved proposal is offered again', () => {
    const queued = proposal({ entryId: null })
    const saved = applyRecordedMacros([], [queued]).entries
    const replay = applyRecordedMacros(saved, [queued])
    expect(replay.entries).toHaveLength(1)
    expect(replay.entries[0]).toBe(saved[0])
  })

  it('rejects proposals whose entry is missing or whose rule cannot be validated, leaving entries untouched', () => {
    const noPassword = entry({ id: 'login', title: 'Portal', space: 'shared', url: 'https://portal.example/login', fields: [] })
    const result = applyRecordedMacros([noPassword], [proposal(), proposal({ proposalId: 'p-missing00000000', entryId: 'nope' })])
    expect(result.applied).toEqual([])
    expect(result.rejected).toHaveLength(2)
    expect(result.entries).toEqual([noPassword])
  })
})

// Contract §8: the extension generates the new mailbox password but only this app writes the encrypted
// vault, so staging, promotion and rollback all land here. Real generated values, no stand-ins.
describe('mailbox password rotation records', () => {
  const HANDOFF = 'r'.repeat(43)
  const OLD_PASSWORD = 'old-value-not-real'
  const mailbox = (): VaultEntry => entry({
    id: 'entry-mail', title: 'メール', space: 'personal', url: 'https://mail.example.test',
    fields: [
      { id: 'u', label: 'ID', purpose: 'username', value: 'user@example.test', sensitive: false, autofill: true },
      { id: 'p', label: 'パスワード', purpose: 'password', value: OLD_PASSWORD, sensitive: true, autofill: true },
    ],
  })
  const record = (partial: Partial<RotationRecord> = {}): RotationRecord => ({
    handoffId: HANDOFF, credentialId: 'entry-mail', credentialPath: '個人 / メール',
    newPassword: null, stagedAt: 1_000, outcome: null, ...partial,
  })
  const passwordOf = (entries: VaultEntry[]) => entries[0]!.fields.find((field) => field.purpose === 'password')?.value
  const pendingOf = (entries: VaultEntry[]) => entries[0]!.fields.find((field) => field.id === pendingPasswordFieldId(HANDOFF))?.value

  it('stages the new value beside the old one and keeps the old one usable', () => {
    const newPassword = generateMailboxPassword()
    const result = applyRotationRecords([mailbox()], [record({ newPassword })])
    expect(result.staged).toHaveLength(1)
    expect(result.acknowledge).toEqual([HANDOFF])
    expect(passwordOf(result.entries)).toBe(OLD_PASSWORD)
    expect(pendingOf(result.entries)).toBe(newPassword)
    // the pending value is marked sensitive and is never offered for autofill
    const pending = result.entries[0]!.fields.find((field) => field.id === pendingPasswordFieldId(HANDOFF))!
    expect(pending).toMatchObject({ purpose: 'secret', sensitive: true, autofill: false })
  })

  it('promotes the pending value and drops the old one', () => {
    const newPassword = generateMailboxPassword()
    const staged = applyRotationRecords([mailbox()], [record({ newPassword })]).entries
    const promoted = applyRotationRecords(staged, [record({ outcome: 'promote' })])
    expect(promoted.promoted).toHaveLength(1)
    expect(passwordOf(promoted.entries)).toBe(newPassword)
    expect(pendingOf(promoted.entries)).toBeUndefined()
    expect(JSON.stringify(promoted.entries)).not.toContain(OLD_PASSWORD)
  })

  it('rolls back by dropping the pending value and leaving the old one in place', () => {
    const newPassword = generateMailboxPassword()
    const staged = applyRotationRecords([mailbox()], [record({ newPassword })]).entries
    const rolled = applyRotationRecords(staged, [record({ outcome: 'rollback' })])
    expect(rolled.rolledBack).toHaveLength(1)
    expect(passwordOf(rolled.entries)).toBe(OLD_PASSWORD)
    expect(pendingOf(rolled.entries)).toBeUndefined()
    expect(JSON.stringify(rolled.entries)).not.toContain(newPassword)
  })

  // A personal and a shared item can carry the same id. The record names the space it was chosen from, and
  // only that item changes; without a space and with two candidates, nothing is written rather than a guess.
  it('writes only the item in the space the rotation was chosen from', () => {
    const newPassword = generateMailboxPassword()
    const personal = mailbox()
    const shared = { ...mailbox(), space: 'shared' as const }
    const result = applyRotationRecords([personal, shared], [record({ newPassword, outcome: 'promote', targetSpace: 'shared' })])
    expect(result.promoted).toHaveLength(1)
    expect(result.entries).toHaveLength(2)
    expect(result.entries.find((item) => item.space === 'personal')).toEqual(personal)
    expect(result.entries.find((item) => item.space === 'shared')!.fields.find((field) => field.purpose === 'password')?.value).toBe(newPassword)
  })

  it('does not guess between two items with the same id when the record has no space', () => {
    const personal = mailbox()
    const shared = { ...mailbox(), space: 'shared' as const }
    const result = applyRotationRecords([personal, shared], [record({ newPassword: generateMailboxPassword(), outcome: 'promote' })])
    expect(result.rejected).toHaveLength(1)
    expect(result.acknowledge).toEqual([])
    expect(result.entries).toEqual([personal, shared])
  })

  it('applies a value and its outcome in one round when this vault never saw the staged record', () => {
    const newPassword = generateMailboxPassword()
    const promoted = applyRotationRecords([mailbox()], [record({ newPassword, outcome: 'promote' })])
    expect(passwordOf(promoted.entries)).toBe(newPassword)
    expect(pendingOf(promoted.entries)).toBeUndefined()

    const rolled = applyRotationRecords([mailbox()], [record({ newPassword, outcome: 'rollback' })])
    expect(passwordOf(rolled.entries)).toBe(OLD_PASSWORD)
    expect(JSON.stringify(rolled.entries)).not.toContain(newPassword)
  })

  it('leaves an already staged record alone until its outcome arrives', () => {
    const staged = applyRotationRecords([mailbox()], [record({ newPassword: generateMailboxPassword() })]).entries
    const waiting = applyRotationRecords(staged, [record()])
    expect(waiting.acknowledge).toEqual([])
    expect(waiting.entries).toEqual(staged)
  })

  it('keeps records it cannot apply unacknowledged', () => {
    const missingEntry = applyRotationRecords([mailbox()], [record({ credentialId: 'gone', outcome: 'promote' })])
    expect(missingEntry.rejected).toHaveLength(1)
    expect(missingEntry.acknowledge).toEqual([])
    expect(missingEntry.entries[0]!.fields).toEqual(mailbox().fields)

    const nothingToPromote = applyRotationRecords([mailbox()], [record({ outcome: 'promote' })])
    expect(nothingToPromote.rejected).toHaveLength(1)
    expect(nothingToPromote.acknowledge).toEqual([])
    expect(passwordOf(nothingToPromote.entries)).toBe(OLD_PASSWORD)
  })

  it('never exposes a pending value to the extension session', () => {
    const newPassword = generateMailboxPassword()
    const staged = applyRotationRecords([mailbox()], [record({ newPassword })]).entries
    expect(JSON.stringify(buildExtensionCredentials(staged))).not.toContain(newPassword)
  })
})

/**
 * The broker holds the ledger of paired apps, and it is read through the extension. It is not vault data, so
 * the only check here is that it has a shape safe to show on screen; it never contains any secret values.
 */
describe('§25.10.10 paired local apps', () => {
  const NODE_SHA256 = 'a'.repeat(64)
  const valid = {
    appId: 'fax-desktop', displayName: 'FAX-Desktop',
    binaryPath: 'C:/Program Files/FAX-Desktop/fax-desktop.exe', binarySha256: NODE_SHA256,
    pairedAt: 1_756_000_000_000, revokedAt: null, persisted: true,
  }

  it('keeps the executable identity a person needs in order to judge what they are revoking', () => {
    expect(parsePairedApp(valid)).toEqual({ ...valid, shortHash: 'aaaaaaaa' })
  })

  it('drops a record whose executable cannot be named, and reads a revocation as a tombstone', () => {
    expect(parsePairedApp({ ...valid, binarySha256: 'not-a-hash' })).toBeNull()
    expect(parsePairedApp({ ...valid, binaryPath: '' })).toBeNull()
    expect(parsePairedApp({ ...valid, appId: 'FAX Desktop' })).toBeNull()
    expect(parsePairedApp({ ...valid, pairedAt: '2026-08-30' })).toBeNull()
    expect(parsePairedApp(null)).toBeNull()
    expect(parsePairedApp({ ...valid, revokedAt: 1_756_000_100_000 })?.revokedAt).toBe(1_756_000_100_000)
    // A broker that could not save the ledger raises that one bit so the person is told (never forget
    // silently).
    expect(parsePairedApp({ ...valid, persisted: false })?.persisted).toBe(false)
  })

  it('answers with nothing rather than throwing when no extension is connected', async () => {
    expect(await pullPairedApps('')).toEqual([])
    expect(await revokePairedApp('fax-desktop', '')).toBe(false)
  })
})

// The desktop window (WebView2) has no chrome.runtime, yet an extension id saved there made every unlock and
// every 10-minute sync fail and show "The browser extension is not connected". Where no Chromium extension
// can be reached, the vault must treat itself as having no extension, without reading storage.
describe('where no Chromium extension can be reached', () => {
  it('reports no extension id instead of the one saved in storage', () => {
    expect((globalThis as { chrome?: unknown }).chrome).toBeUndefined()
    expect(getBrowserExtensionId()).toBe('')
  })
})
