import { describe, expect, it } from 'vitest'
import { createHash, randomUUID } from 'node:crypto'

import type { VaultEntry } from '../features/vault/types'
import type { AppGrant } from '../features/appGrants/appGrants'
import { acceptsInstallRequest, appUnlockCandidates, approvedInstallation, canDeliverHandoff, changedExecutable, candidatesForPending, createAppHandoffFailureReporter, deliveryLogs, publicAppUnlockCandidates, publicHandoffChoices, requiresHumanApproval, resolveHandoffSelection, runEachHandoff, serverInstallCandidates, shouldAutoDeliverHandoff, signatureRequest, siteLoginCandidates, validPending, credentialDeliveryArguments } from './desktopAppHandoff'

function entry(partial: Partial<VaultEntry> & Pick<VaultEntry, 'id' | 'title'>): VaultEntry {
  return {
    parentId: null,
    kind: 'login',
    description: '',
    environment: 'local',
    ownerLabel: '',
    url: '',
    fields: [],
    tags: [],
    favorite: false,
    space: 'personal',
    updatedAt: '2026-09-13T00:00:00.000Z',
    ...partial,
  }
}

const handoff = {
  handoffId: 'a'.repeat(43),
  appId: 'mail-thunder',
  displayName: 'Mail-Thunder',
  requestId: 'request-1',
  purpose: 'app_unlock' as const,
  expiresAt: Date.now() + 10_000,
  match: { email: '', hosts: [], profileHint: '合同会社青空' },
}

describe('desktop application handoff discovery', () => {
  it.each([
    ['app_unlock', { email: '', hosts: [], profileHint: '' }],
    ['site_login', { email: '', hosts: ['login.example.test'], profileHint: '' }],
    ['mail_account', { email: 'person@example.test', hosts: [], profileHint: '' }],
    ['mail_account_provision', { email: 'person@example.test', hosts: [], profileHint: '' }],
    ['server_secret_install', { email: '', hosts: [], profileHint: '' }],
  ] as const)('never offers an archived item for %s', (purpose, match) => {
    const item = entry({ id: 'item', title: 'Mail-Thunder', url: 'https://login.example.test/', fields: [
      { id: 'mail', label: 'メール', purpose: 'email', value: 'person@example.test', sensitive: false, autofill: true },
      { id: 'user', label: 'ID', purpose: 'username', value: 'person@example.test', sensitive: false, autofill: true },
      { id: 'password', label: 'パスワード', purpose: 'password', value: 'value', sensitive: true, autofill: true },
      { id: 'dest', label: '配置先 秘密値', purpose: 'text', value: 'root@192.0.2.10:/etc/app/token', sensitive: false, autofill: false },
      { id: 'secret', label: '秘密値', purpose: 'secret', value: 'secret-value', sensitive: true, autofill: false },
    ] })
    const request = { ...handoff, purpose, match: { ...match, hosts: [...match.hosts] },
      ...(purpose === 'server_secret_install' ? { appId: 'code-rei-server-install', target: { dest: 'root@192.0.2.10:/etc/app/token' } } : {}) }
    const count = (value: VaultEntry) => candidatesForPending([value], request)?.candidates.length
    expect(count(item)).toBeGreaterThan(0)
    expect(count({ ...item, archived: true })).toBe(0)
  })

  it('takes a mailbox order from any paired app that names the address', () => {
    const order = { ...handoff, appId: 'another-app', appIdentity: null, purpose: 'mail_account_provision', match: { email: 'box@example.test', hosts: ['example.test'], profileHint: '' } }
    expect(validPending(order)).toBe(true)
    expect(validPending({ ...order, match: { ...order.match, email: '' } })).toBe(false)
  })

  it('records every item a delivery handed over, the API key of a mailbox order included', () => {
    const logs = deliveryLogs([
      { id: 'mailbox', space: 'shared', title: 'Mail', path: '共有 / Mail', username: 'a', password: 'b' },
      { id: 'api', space: 'personal', title: 'API', path: '個人 / API', username: 'c', password: 'd' },
      { id: 'vault-cli-list', title: 'list', path: 'list', username: 'e', password: '-' },
    ], { at: '2030-01-01T00:00:00.000Z', appId: 'app', appLabel: 'App', auto: false })
    expect(logs.map(({ entryId, entrySpace, entryPath }) => [entryId, entrySpace, entryPath]))
      .toEqual([['mailbox', 'shared', '共有 / Mail'], ['api', 'personal', '個人 / API']])
    expect(JSON.stringify(logs)).not.toMatch(/"[bd]"/u)
  })

  it('goes on to the next request when one fails', async () => {
    const done: number[] = []
    const failures: unknown[] = []
    await runEachHandoff([1, 2, 3], async (item) => {
      if (item === 1) throw new Error('first')
      done.push(item)
    }, (error) => failures.push(error))
    expect(done).toEqual([2, 3])
    expect(failures).toHaveLength(1)
  })

  // A personal item and a shared item may carry the same id (each space numbers its own items). Choosing the
  // shared one must hand over the shared value, not whichever item with that id comes first.
  it.each([
    ['app_unlock', { email: '', hosts: [], profileHint: '' }, 'Mail-Thunder', ''],
    ['site_login', { email: '', hosts: ['login.example.test'], profileHint: '' }, 'ログイン', 'https://login.example.test/'],
    ['vault_cli_get', { email: '', hosts: [], profileHint: 'same-id', fieldHints: ['password'] as string[] }, 'CLI', ''],
  ] as const)('keeps a personal and a shared item with the same id apart for %s', (purpose, match, title, url) => {
    const twin = (space: 'personal' | 'shared', value: string) => entry({
      id: 'same-id', title, space, url,
      fields: [{ id: 'password', label: 'パスワード', purpose: 'password', value, sensitive: true, autofill: true }],
    })
    const request = { ...handoff, purpose, match: { ...match, hosts: [...match.hosts] } }
    const pending = candidatesForPending([twin('personal', 'personal-value'), twin('shared', 'shared-value')], request)
    expect(pending).not.toBeNull()
    const choices = publicHandoffChoices(request, pending!.candidates).candidates
    expect(choices).toHaveLength(2)
    expect(new Set(choices.map((choice) => choice.id)).size).toBe(2)
    const shared = choices.find((choice) => choice.path.startsWith('共有'))!
    const resolved = resolveHandoffSelection(request, pending!.candidates, pending!.candidates, shared.id)
    expect(resolved.state).toBe('ready')
    expect(resolved.state === 'ready' && resolved.selected.password).toBe('shared-value')
  })

  describe('server secret installation', () => {
    const sshDestination = (user: string, host: string, path: string) => {
      const userHostSeparator = String.fromCharCode(0x40)
      return `${user}${userHostSeparator}${host}:${path}`
    }
    const dest = sshDestination('fixture-user', 'fixture-host', '/home/fixture-user/kv-install-test-a/key')
    const installHandoff = (profileHint = '') => ({
      ...handoff,
      purpose: 'server_secret_install' as const,
      match: { profileHint },
      target: { dest },
    })

    it('rejects an install request with extra target fields', () => {
      expect(candidatesForPending([], installHandoff())).not.toBeNull()
      expect(candidatesForPending([], {
        ...installHandoff(),
        target: { dest, unexpected: 'ignored-data' },
      })).toBeNull()
    })
    const secretEntry = (id: string, destination = dest, sensitiveDestination = false, value = 'temporary-test-secret') => entry({
      id,
      title: `試験項目 ${id}`,
      fields: [
        { id: 'api-key', label: 'APIキー', purpose: 'secret', value, sensitive: true, autofill: false },
        { id: 'placement', label: '配置先 APIキー', purpose: 'text', value: destination, sensitive: sensitiveDestination, autofill: false },
      ],
    })

    it('reuses a placement approval only for the same requester, executable, item, destination and value', async () => {
      const now = new Date().toISOString()
      const identity = { path: 'C:/Apps/Fixture.exe', sha256: 'a'.repeat(64) }
      const request = {
        ...installHandoff(), appId: 'code-rei-server-install',
        installRequester: { appId: 'key-vault-cli', identity },
      }
      const original = secretEntry('placement')
      const selected = serverInstallCandidates([original], request)[0]!.credential
      const valueDigest = createHash('sha256').update(JSON.stringify([
        'key-vault-server-install-v1', selected.selectionKey, dest, selected.serverSecretValue,
      ])).digest('hex')
      const installation = { destination: dest, valueDigest }
      const grant: AppGrant = {
        id: randomUUID(), appId: 'key-vault-cli', appLabel: 'Key-Vault CLI',
        entryId: original.id, entrySpace: original.space, purpose: request.purpose,
        binaryPath: identity.path, binarySha256: identity.sha256, installation, createdAt: now, revokedAt: null,
        createdByDeviceId: 'test-device', lastUsedAt: null, identityUpdatedAt: now,
      }
      expect(await approvedInstallation(request, selected, () => [grant])).toEqual(installation)
      expect(await approvedInstallation(request, selected, () => [])).toBeUndefined()
      expect(await approvedInstallation(request, selected, () => [{ ...grant, revokedAt: now }])).toBeUndefined()
      for (const installRequester of [
        { appId: 'code-rei-adapter-host', identity },
        { appId: 'key-vault-cli', identity: { ...identity, sha256: 'b'.repeat(64) } },
        { appId: 'key-vault-cli', identity: { ...identity, path: 'C:/Apps/Other.exe' } },
        { appId: null, identity: null },
      ]) {
        expect(await approvedInstallation({ ...request, installRequester }, selected, () => [grant])).toBeUndefined()
      }
      const changedValue = secretEntry(original.id, dest, false, 'changed-test-value')
      const otherItem = secretEntry('other-item')
      for (const item of [changedValue, otherItem, { ...original, space: 'shared' as const }]) {
        const candidate = serverInstallCandidates([item], request)[0]!.credential
        expect(await approvedInstallation(request, candidate, () => [grant])).toBeUndefined()
      }
      const newDestination = dest + '.new'
      const movedRequest = { ...request, target: { dest: newDestination } }
      const moved = serverInstallCandidates([secretEntry(original.id, newDestination)], movedRequest)[0]!.credential
      expect(await approvedInstallation(movedRequest, moved, () => [grant])).toBeUndefined()
    })

    it('accepts managed legacy clients and ignores placement requests from older brokers', () => {
      const request = { ...installHandoff(), appId: 'code-rei-server-install' }
      expect(acceptsInstallRequest(request)).toBe(false)
      expect(acceptsInstallRequest({ ...request, installRequester: { appId: null, identity: null } })).toBe(true)
    })

    it('selects only a non-secret placement field with a full NFKC destination match', () => {
      const fullWidthDestination = dest.replaceAll('fixture-user', 'ｆｉｘｔｕｒｅ-ｕｓｅｒ')
      expect(fullWidthDestination).not.toBe(dest)
      const candidates = serverInstallCandidates([secretEntry('match', fullWidthDestination)], installHandoff())

      expect(candidates.map(({ credential }) => credential.id)).toEqual(['match:api-key'])
      expect(candidates[0]?.credential.serverSecretValue).toBe('temporary-test-secret')
    })

    it('does not match a missing or prefix-only destination', () => {
      expect(serverInstallCandidates([secretEntry('missing', 'user@host:/other')], installHandoff())).toEqual([])
      expect(serverInstallCandidates([secretEntry('prefix', `${dest}/extra`)], installHandoff())).toEqual([])
    })

    it('does not offer an empty value or a secret placement field', () => {
      expect(serverInstallCandidates([secretEntry('empty', dest, false, '')], installHandoff())).toEqual([])
      expect(serverInstallCandidates([secretEntry('secret-placement', dest, true)], installHandoff())).toEqual([])
    })

    it('rejects an empty ordinary source when an OTP secret has the same name', () => {
      const ambiguous = secretEntry('otp-name-collision', dest, false, '')
      ambiguous.fields.push({ id: 'otp', label: 'APIキー', purpose: 'otp-secret', value: 'otp-fixture-secret', sensitive: true, autofill: true })
      expect(serverInstallCandidates([ambiguous], installHandoff())).toEqual([])
    })

    it('rejects an OTP secret as the sole field for server installation', () => {
      const otpOnly = secretEntry('otp-only', dest, false, 'otp-fixture-secret')
      otpOnly.fields[0]!.purpose = 'otp-secret'
      expect(serverInstallCandidates([otpOnly], installHandoff())).toEqual([])
    })
    it('keeps two items with the same destination separately selectable', () => {
      const candidates = serverInstallCandidates([
        secretEntry('first'), secretEntry('second'),
      ], installHandoff())

      expect(candidates.map(({ credential }) => credential.selectionKey)).toEqual([
        JSON.stringify(['personal', 'first', 'api-key']),
        JSON.stringify(['personal', 'second', 'api-key']),
      ])
    })

    it('uses an entry hint only to narrow the exact destination matches', () => {
      const candidates = serverInstallCandidates([
        secretEntry('first'), secretEntry('second'),
      ], installHandoff('試験項目 second'))

      expect(candidates.map(({ credential }) => credential.id)).toEqual(['second:api-key'])
    })
  })

  it('reports a stable failure code once without recording native error details', () => {
    const notices: string[] = []
    const records: Array<{ stage: string; code: string }> = []
    const report = createAppHandoffFailureReporter(
      (message) => notices.push(message),
      (stage, code) => records.push({ stage, code }),
    )

    report('candidate-report', 'handoff path returned 401: private native detail')
    report('candidate-report', 'handoff path returned 401: another private detail')

    expect(notices).toEqual(['アプリ連携の候補件数の報告に失敗しました（APP_HANDOFF_CANDIDATE_REPORT_HTTP_401）。'])
    expect(records).toEqual([{ stage: 'candidate-report', code: 'APP_HANDOFF_CANDIDATE_REPORT_HTTP_401' }])
    expect(JSON.stringify([notices, records])).not.toContain('private native detail')
  })

  it('preserves a native handoff error code for display and developer records', () => {
    const notices: string[] = []
    const records: Array<{ stage: string; code: string }> = []
    const report = createAppHandoffFailureReporter(
      (message) => notices.push(message),
      (stage, code) => records.push({ stage, code }),
    )

    report('delivery', 'APP_HANDOFF_VAULT_LOCKED')

    expect(notices).toEqual(['アプリ連携の資格情報の受け渡しに失敗しました（APP_HANDOFF_VAULT_LOCKED）。'])
    expect(records).toEqual([{ stage: 'delivery', code: 'APP_HANDOFF_VAULT_LOCKED' }])
  })

  it('does not claim that delivery failed when only the result report failed', () => {
    const notices: string[] = []
    const report = createAppHandoffFailureReporter((message) => notices.push(message), () => undefined)

    report('delivery', 'APP_HANDOFF_RESULT_REPORT_HTTP_401')

    expect(notices).toEqual([
      'アプリへ資格情報を渡した可能性がありますが、受領結果を確認できませんでした（APP_HANDOFF_RESULT_REPORT_HTTP_401）。再試行前に要求側の状態を確認してください。',
    ])
  })

  it('asks the user to update both sides when delivery protocols disagree', () => {
    const notices: string[] = []
    const report = createAppHandoffFailureReporter((message) => notices.push(message), () => undefined)
    report('delivery', 'APP_HANDOFF_DELIVERY_PROTOCOL_INVALID')
    expect(notices).toEqual(['受け渡し方式が一致しません。鍵ハブと連携先のアプリを更新してから、依頼を出し直してください。'])
  })

  it('requires an active pump and an unexpired request before delivery', () => {
    const now = Date.now()
    expect(canDeliverHandoff(true, now + 1, now)).toBe(true)
    expect(canDeliverHandoff(false, now + 1, now)).toBe(false)
    expect(canDeliverHandoff(true, now, now)).toBe(false)
    expect(canDeliverHandoff(true, Number.NaN, now)).toBe(false)
  })

  it('requires human approval when the broker cannot identify the requesting app', () => {
    expect(requiresHumanApproval({ ...handoff, appIdentity: null })).toBe(true)
    expect(requiresHumanApproval({ ...handoff, appIdentity: {} })).toBe(true)
    expect(requiresHumanApproval({ ...handoff, appIdentity: { path: 'C:/Apps/MailThunder.exe' } })).toBe(true)
    expect(requiresHumanApproval({ ...handoff, appIdentity: { path: 'C:/Apps/MailThunder.exe', sha256: 'a'.repeat(64) } })).toBe(false)
  })

  it('requires a live grant for the exact app, item, space and observed executable', () => {
    const appIdentity = { path: 'C:/Apps/MailThunder.exe', sha256: 'a'.repeat(64) }
    const identified = { ...handoff, appIdentity }
    const candidates = [{ credential: { id: 'item:password', entryId: 'item', space: 'personal' as const,
      title: 'Fixture', path: 'Personal / Fixture', username: '', password: 'fixture-only' } }]
    const grant: AppGrant = { id: randomUUID(), appId: handoff.appId, appLabel: handoff.displayName,
      entryId: 'item', entrySpace: 'personal', purpose: 'app_unlock', createdAt: new Date().toISOString(), createdByDeviceId: '',
      lastUsedAt: null, revokedAt: null, binaryPath: appIdentity.path, binarySha256: appIdentity.sha256, identityUpdatedAt: null }
    expect(shouldAutoDeliverHandoff(identified, candidates, [])).toBe(false)
    expect(shouldAutoDeliverHandoff(identified, candidates, [grant])).toBe(true)
    expect(shouldAutoDeliverHandoff(identified, candidates, [{ ...grant, purpose: '' }])).toBe(false)
    expect(changedExecutable(identified, candidates, [])).toBeUndefined()
    expect(changedExecutable(identified, candidates, [grant])).toBeUndefined()
    const replaced = { ...grant, binaryPath: 'C:/Old/MailThunder.exe', binarySha256: 'b'.repeat(64) }
    expect(changedExecutable(identified, candidates, [replaced])).toEqual({
      before: 'C:/Old/MailThunder.exe · bbbbbbbb', now: 'C:/Apps/MailThunder.exe · aaaaaaaa' })
    expect(changedExecutable(identified, candidates, [replaced, grant])).toBeUndefined()
    expect(changedExecutable(identified, candidates, [{ ...replaced, revokedAt: grant.createdAt }])).toBeUndefined()
    expect(shouldAutoDeliverHandoff(identified, candidates, [{ ...grant, entrySpace: 'shared' }])).toBe(false)
    expect(shouldAutoDeliverHandoff(identified, candidates, [{ ...grant, entryId: 'another-item' }])).toBe(false)
    expect(shouldAutoDeliverHandoff(identified, candidates, [{ ...grant, appId: 'another-app' }])).toBe(false)
    expect(shouldAutoDeliverHandoff(identified, candidates, [{ ...grant, revokedAt: grant.createdAt }])).toBe(false)
    expect(shouldAutoDeliverHandoff(identified, candidates, [{ ...grant, binarySha256: 'b'.repeat(64) }])).toBe(false)
    expect(shouldAutoDeliverHandoff({ ...identified, appIdentity: null }, candidates, [grant])).toBe(false)
    expect(shouldAutoDeliverHandoff(identified, [...candidates, ...candidates], [grant])).toBe(false)
  })

  it('does not treat the personal vault label as a matching application profile', () => {
    const companyCredential = entry({
      id: randomUUID(),
      title: 'Mail-Thunder',
      ownerLabel: '合同会社青空',
      tags: ['個人用'],
      space: 'shared',
      fields: [{ id: 'password', label: 'パスワード', purpose: 'password', value: randomUUID(), sensitive: true, autofill: true }],
    })
    const personalRequest = {
      ...handoff,
      match: { ...handoff.match, profileHint: '個人' },
    }

    expect(publicAppUnlockCandidates([companyCredential], personalRequest)).toEqual([])
  })

  it('requires an exact match when the item has an explicit owner profile', () => {
    const neighboringOwnerCredential = entry({
      id: randomUUID(),
      title: 'Mail-Thunder',
      ownerLabel: '合同会社青空支店',
      fields: [{ id: 'password', label: 'パスワード', purpose: 'password', value: randomUUID(), sensitive: true, autofill: true }],
    })
    const ownerRequest = {
      ...handoff,
      match: { ...handoff.match, profileHint: '合同会社青空' },
    }

    expect(publicAppUnlockCandidates([neighboringOwnerCredential], ownerRequest)).toEqual([])
  })

  it('selects a site login by HTTPS host and optional profile without depending on folders', () => {
    const target = entry({
      id: 'site-a', title: '業務サイト', ownerLabel: '合同会社青空', url: 'https://portal.example.jp/login',
      fields: [
        { id: 'user', label: 'ID', purpose: 'username', value: 'private-user', sensitive: true, autofill: true },
        { id: 'password', label: 'パスワード', purpose: 'password', value: 'private-password', sensitive: true, autofill: true },
      ],
    })
    const other = entry({
      id: 'site-b', title: '別会社', ownerLabel: '株式会社若葉', url: 'https://other.example.jp/login',
      fields: [{ id: 'password', label: 'パスワード', purpose: 'password', value: 'other', sensitive: true, autofill: true }],
    })
    const request = {
      ...handoff,
      purpose: 'site_login' as const,
      match: { email: '', hosts: ['portal.example.jp'], profileHint: '合同会社青空' },
    }
    expect(siteLoginCandidates([other, target], request).map(({ credential }) => credential.id)).toEqual(['site-a'])
  })

  it('requires the registered application name and keeps only the matching profile when available', () => {
    const exact = entry({
      id: 'exact',
      title: 'Mail-Thunder',
      ownerLabel: '合同会社青空',
      fields: [
        { id: 'password', label: 'パスワード', purpose: 'password', value: 'secret', sensitive: true, autofill: true },
      ],
    })
    const fallback = entry({
      id: 'fallback',
      title: 'Mail-Thunder',
      ownerLabel: '株式会社若葉',
      fields: [{ id: 'password', label: 'パスワード', purpose: 'password', value: 'other', sensitive: true, autofill: true }],
    })
    const sameOwnerOtherApp = entry({
      id: 'same-owner-other-app',
      title: '別アプリ',
      ownerLabel: '合同会社青空',
      fields: [{ id: 'password', label: 'パスワード', purpose: 'password', value: 'other-app', sensitive: true, autofill: true }],
    })
    expect(appUnlockCandidates([fallback, sameOwnerOtherApp, exact], handoff).map((candidate) => candidate.credential.id))
      .toEqual(['exact:password'])
  })

  it('uses an application credential even when it has no profile metadata', () => {
    const named = entry({
      id: 'named',
      title: 'Mail-Thunder',
      fields: [{ id: 'password', label: 'パスワード', purpose: 'password', value: 'secret', sensitive: true, autofill: true }],
    })
    const secretOnly = entry({
      id: 'secret-only',
      title: '別アプリ',
      fields: [{ id: 'password', label: 'パスワード', purpose: 'password', value: 'mail-thunder', sensitive: true, autofill: true }],
    })
    expect(appUnlockCandidates([secretOnly, named], handoff).map((candidate) => candidate.credential.id))
      .toEqual(['named:password'])
  })

  it('does not match credentials by an untrusted display name from another paired app', () => {
    const lookalike = entry({
      id: 'lookalike',
      title: 'Mail-Thunder',
      fields: [{ id: 'password', label: 'パスワード', purpose: 'password', value: 'secret', sensitive: true, autofill: true }],
    })
    const otherApp = { ...handoff, appId: 'other-paired-app', displayName: 'Mail-Thunder' }
    expect(appUnlockCandidates([lookalike], otherApp)).toEqual([])
  })

  it('preserves app id separators so distinct registered ids cannot collide', () => {
    const lookalike = entry({
      id: 'lookalike-id',
      title: 'Mail-Thunder',
      fields: [{ id: 'password', label: 'パスワード', purpose: 'password', value: 'secret', sensitive: true, autofill: true }],
    })
    expect(appUnlockCandidates([lookalike], { ...handoff, appId: 'mai-l-thunder' })).toEqual([])
  })

  it('prefers an application candidate matching the requested profile anywhere in its non-secret metadata', () => {
    const generic = entry({
      id: 'generic',
      title: 'Mail-Thunder',
      fields: [{ id: 'password', label: 'パスワード', purpose: 'password', value: 'generic-secret', sensitive: true, autofill: true }],
    })
    const aozora = entry({ id: 'aozora', title: '青空', kind: 'group' })
    const apps = entry({ id: 'apps', title: 'アプリ', kind: 'group', parentId: aozora.id })
    const target = entry({
      id: 'target',
      title: 'Mail-Thunder',
      parentId: apps.id,
      fields: [{ id: 'password', label: 'パスワード', purpose: 'password', value: 'aozora-secret', sensitive: true, autofill: true }],
    })

    expect(appUnlockCandidates([generic, aozora, apps, target], handoff)
      .map((candidate) => candidate.credential.id)).toEqual(['target:password'])
  })

  it('collapses exact duplicate application credentials before deciding whether selection is needed', () => {
    const first = entry({
      id: 'first', title: 'Mail-Thunder',
      fields: [
        { id: 'username', label: 'ログインID', purpose: 'username', value: 'same-user', sensitive: false, autofill: true },
        { id: 'password', label: 'パスワード', purpose: 'password', value: 'same-secret', sensitive: true, autofill: true },
      ],
    })
    const duplicate = entry({
      ...first,
      id: 'duplicate',
      fields: first.fields.map((field) => ({ ...field, id: `copy-${field.id}` })),
    })

    expect(appUnlockCandidates([first, duplicate], handoff).map((candidate) => candidate.credential.id))
      .toEqual(['first:password'])
  })

  it('matches both company and application through the nested path', () => {
    const aozora = entry({ id: 'aozora', title: '青空', kind: 'group' })
    const apps = entry({ id: 'apps', title: 'アプリ', kind: 'group', parentId: aozora.id })
    const mail = entry({ id: 'mail', title: 'Mail-Thunder', kind: 'group', parentId: apps.id })
    const nested = entry({
      id: 'nested',
      title: '金庫用パスワード',
      parentId: mail.id,
      fields: [{ id: 'password', label: 'Mail金庫用パスワード', purpose: 'secret', value: 'nested-secret', sensitive: true, autofill: true }],
    })
    const nestedHandoff = {
      ...handoff,
      match: { ...handoff.match, fieldHints: ['金庫用パスワード', 'パスワード'] },
    }
    expect(appUnlockCandidates([aozora, apps, mail, nested], nestedHandoff).map(({ credential }) => credential.id))
      .toEqual(['nested:password'])
  })

  it('uses the stable app id and treats typographic separators as the same application name', () => {
    const aozora = entry({ id: 'aozora', title: '青空', kind: 'group' })
    const apps = entry({ id: 'apps', title: 'アプリ', kind: 'group', parentId: aozora.id })
    const mail = entry({
      id: 'mail', title: 'Mail‑Thunder', parentId: apps.id,
      fields: [{ id: 'password', label: 'パスワード', purpose: 'password', value: 'secret', sensitive: true, autofill: true }],
    })
    const renamedDisplay = { ...handoff, displayName: 'メール', match: { ...handoff.match, fieldHints: ['パスワード'] } }

    expect(appUnlockCandidates([aozora, apps, mail], renamedDisplay).map(({ credential }) => credential.id))
      .toEqual(['mail:password'])
  })

  it('accepts an older sensitive custom field when its requested label identifies the unlock password', () => {
    const aozora = entry({ id: 'aozora', title: '青空', kind: 'group' })
    const apps = entry({ id: 'apps', title: 'アプリ', kind: 'group', parentId: aozora.id })
    const mail = entry({
      id: 'mail', title: 'Mail-Thunder', parentId: apps.id,
      fields: [
        { id: 'legacy-password', label: '金庫用パスワード', purpose: 'text', value: 'secret', sensitive: true, autofill: false },
        { id: 'ordinary-text', label: '説明', purpose: 'text', value: 'not-a-secret', sensitive: false, autofill: false },
      ],
    })
    const fieldScoped = { ...handoff, match: { ...handoff.match, fieldHints: ['金庫用パスワード', 'パスワード'] } }

    expect(appUnlockCandidates([aozora, apps, mail], fieldScoped).map(({ credential }) => credential.id))
      .toEqual(['mail:legacy-password'])
  })

  it('does not treat a sensitive username as the application unlock password', () => {
    const candidate = entry({
      id: 'named', title: 'Mail-Thunder', ownerLabel: '合同会社青空',
      fields: [
        { id: 'username', label: 'パスワード', purpose: 'username', value: 'private-user', sensitive: true, autofill: true },
      ],
    })

    expect(appUnlockCandidates([candidate], {
      ...handoff,
      match: { ...handoff.match, fieldHints: ['パスワード'] },
    })).toEqual([])
  })

  it('keeps a typed password or secret field even when its display label is user-defined', () => {
    const aozora = entry({ id: 'aozora', title: '青空', kind: 'group' })
    const apps = entry({ id: 'apps', title: 'アプリ', kind: 'group', parentId: aozora.id })
    const mail = entry({
      id: 'mail', title: 'Mail-Thunder', parentId: apps.id,
      fields: [
        { id: 'vault-password', label: 'Mail本体の解除キー', purpose: 'secret', value: 'secret', sensitive: true, autofill: false },
      ],
    })
    const fieldScoped = { ...handoff, match: { ...handoff.match, fieldHints: ['金庫用パスワード', 'パスワード'] } }

    expect(appUnlockCandidates([aozora, apps, mail], fieldScoped).map(({ credential }) => credential.id))
      .toEqual(['mail:vault-password'])
  })

  it('uses the named vault password stored inside the nested application item', () => {
    const owner = entry({ id: 'owner', title: 'Owner A', kind: 'group' })
    const apps = entry({ id: 'apps', title: 'Applications', kind: 'group', parentId: owner.id })
    const target = entry({
      id: 'target',
      title: 'Sample App',
      parentId: apps.id,
      fields: [
        { id: 'password', label: 'パスワード', purpose: 'password', value: '', sensitive: true, autofill: true },
        { id: 'app-secret', label: 'Application master secret', purpose: 'secret', value: 'nested-secret', sensitive: true, autofill: false },
        { id: 'imap-host', label: 'IMAPサーバー', purpose: 'text', value: 'imap.example.test', sensitive: false, autofill: false },
      ],
    })

    const genericHandoff = {
      ...handoff,
      appId: 'sample-app',
      displayName: 'Sample App',
      match: { ...handoff.match, profileHint: 'Owner A', fieldHints: ['Application master secret'] },
    }
    const candidates = appUnlockCandidates([owner, apps, target], genericHandoff)
    expect(candidates.map(({ credential }) => credential.id)).toEqual(['target:app-secret'])
    expect(candidates[0]?.credential.path).toBe('個人 / Owner A / Applications / Sample App / Application master secret')
    expect(candidates[0]?.credential.password).toBe('nested-secret')
  })

  it('uses the requester profile label to keep another owner out of the candidate list', () => {
    const software = entry({ id: 'software', title: 'ソフトウェア', kind: 'group' })
    const aozora = entry({
      id: 'aozora-mail', title: 'Mail-Thunder', parentId: software.id, ownerLabel: '合同会社青空',
      fields: [{ id: 'password', label: 'パスワード', purpose: 'password', value: 'secret-a', sensitive: true, autofill: true }],
    })
    const ryusho = entry({
      id: 'ryusho-mail', title: 'Mail-Thunder', parentId: software.id, ownerLabel: '株式会社若葉',
      fields: [{ id: 'password', label: 'パスワード', purpose: 'password', value: 'secret-b', sensitive: true, autofill: true }],
    })
    const aozoraOtherApp = entry({
      id: 'aozora-other', title: '別アプリ', parentId: software.id, ownerLabel: '合同会社青空',
      fields: [{ id: 'password', label: 'パスワード', purpose: 'password', value: 'secret-c', sensitive: true, autofill: true }],
    })
    const corporateHandoff = {
      ...handoff,
      match: { ...handoff.match, profileHint: '合同会社青空', fieldHints: ['パスワード'] },
    }

    const candidates = publicAppUnlockCandidates([software, aozora, ryusho, aozoraOtherApp], corporateHandoff)
    expect(candidates).toEqual([{
      id: 'aozora-mail:password', title: 'Mail-Thunder — パスワード',
      path: '個人 / 合同会社青空 / ソフトウェア / Mail-Thunder / パスワード',
    }])
  })

  it('does not use the folder hierarchy as profile identity', () => {
    const otherCompanyFolder = entry({ id: 'other-company-folder', title: '株式会社若葉', kind: 'group' })
    const apps = entry({ id: 'apps', title: 'アプリ', kind: 'group', parentId: otherCompanyFolder.id })
    const genericMail = entry({
      id: 'generic-mail', title: 'Mail-Thunder', parentId: apps.id, ownerLabel: '',
      fields: [{ id: 'password', label: 'パスワード', purpose: 'password', value: 'shared-app-secret', sensitive: true, autofill: true }],
    })

    expect(appUnlockCandidates([otherCompanyFolder, apps, genericMail], handoff)
      .map((candidate) => candidate.credential.id)).toEqual(['generic-mail:password'])
  })

  it('matches an owner-labelled MailThunder item through its paired app id', () => {
    const candidate = entry({
      id: 'owner-labelled-mail', title: 'MailThunder', ownerLabel: '合同会社青空', space: 'personal',
      fields: [{ id: 'password', label: 'パスワード', purpose: 'password', value: 'secret', sensitive: true, autofill: true }],
    })
    const ownerHandoff = { ...handoff, match: { ...handoff.match, profileHint: '合同会社青空' } }

    expect(appUnlockCandidates([candidate], ownerHandoff).map(({ credential }) => credential.id))
      .toEqual(['owner-labelled-mail:password'])
  })

  it('matches a personal-space item even when an owner label is present', () => {
    const candidate = entry({
      id: 'personal-owner-labelled-mail', title: 'Mail-Thunder', ownerLabel: '合同会社青空', space: 'personal',
      fields: [{ id: 'password', label: 'パスワード', purpose: 'password', value: 'secret', sensitive: true, autofill: true }],
    })
    const personalHandoff = { ...handoff, match: { ...handoff.match, profileHint: '個人' } }

    expect(appUnlockCandidates([candidate], personalHandoff).map(({ credential }) => credential.id))
      .toEqual(['personal-owner-labelled-mail:password'])
  })

  it('matches MailThunder without punctuation through its paired app id for a personal profile', () => {
    const candidate = entry({
      id: 'unhyphenated-mail', title: 'MailThunder', ownerLabel: '', space: 'personal',
      fields: [{ id: 'password', label: 'パスワード', purpose: 'password', value: 'secret', sensitive: true, autofill: true }],
    })
    const personalHandoff = { ...handoff, match: { ...handoff.match, profileHint: '個人' } }

    expect(appUnlockCandidates([candidate], personalHandoff).map(({ credential }) => credential.id))
      .toEqual(['unhyphenated-mail:password'])
  })

  it('does not treat the display name as the paired application identity', () => {
    const candidate = entry({
      id: 'mail', title: 'Mail-Thunder',
      fields: [{ id: 'password', label: 'パスワード', purpose: 'password', value: 'secret', sensitive: true, autofill: true }],
    })
    const unrelatedApp = { ...handoff, appId: 'unrelated-app', displayName: 'Mail-Thunder' }

    expect(appUnlockCandidates([candidate], unrelatedApp)).toEqual([])
  })

  it('reserves the unpunctuated MailThunder alias for its paired mail-thunder id', () => {
    const candidate = entry({
      id: 'mail', title: 'MailThunder',
      fields: [{ id: 'password', label: 'パスワード', purpose: 'password', value: 'secret', sensitive: true, autofill: true }],
    })

    expect(appUnlockCandidates([candidate], { ...handoff, appId: 'mailthunder' })).toEqual([])
  })

  it('does not throw when a valid app id names an object property', () => {
    const candidate = entry({
      id: 'mail', title: 'MailThunder',
      fields: [{ id: 'password', label: 'パスワード', purpose: 'password', value: 'secret', sensitive: true, autofill: true }],
    })

    expect(appUnlockCandidates([candidate], { ...handoff, appId: 'constructor', displayName: 'MailThunder' })).toEqual([])
  })

  describe('mail account registration (mail_account)', () => {
    const mailbox = (id: string, address: string, extra: Partial<VaultEntry> = {}) => entry({
      id, title: extra.title ?? id,
      fields: [
        { id: 'user', label: 'ユーザー名', purpose: 'username', value: address, sensitive: false, autofill: true },
        { id: 'password', label: 'パスワード', purpose: 'password', value: `pw-${id}`, sensitive: true, autofill: true },
      ],
      ...extra,
    })
    const request = (email: string, hosts: string[] = ['sv1.mail.example', 'example.test']) => ({
      ...handoff,
      purpose: 'mail_account',
      appIdentity: {},
      match: { email, hosts },
    })

    it('finds a URL-less mailbox by its address wherever it was grouped', () => {
      const imported = entry({ id: 'imported', title: 'インポート', kind: 'group' })
      const misc = entry({ id: 'misc', title: '未分類', kind: 'group', parentId: imported.id })
      const target = mailbox('target', 'Info@Example.test', { parentId: misc.id, title: 'メール' })
      const sameServerOtherBox = mailbox('other-box', 'staff@example.test', { url: 'https://sv1.mail.example/' })

      const found = candidatesForPending([imported, misc, sameServerOtherBox, target], request('info@example.test'))
      expect(found?.candidates.map(({ credential }) => credential.id)).toEqual(['target'])
      expect(found?.candidates[0]?.credential.password).toBe('pw-target')
    })

    it('never hands over another mailbox on the same server when an address is given', () => {
      const sameServerOtherBox = mailbox('other-box', 'staff@example.test', { url: 'https://sv1.mail.example/' })
      expect(candidatesForPending([sameServerOtherBox], request('info@example.test'))?.candidates).toEqual([])
    })

    it('offers a choice when the same address is stored in two groups', () => {
      const a = entry({ id: 'a', title: '会社', kind: 'group' })
      const b = entry({ id: 'b', title: '古い取り込み', kind: 'group' })
      const first = mailbox('first', 'info@example.test', { parentId: a.id })
      const second = mailbox('second', 'info@example.test', { parentId: b.id })
      expect(candidatesForPending([a, b, first, second], request('info@example.test'))?.candidates
        .map(({ credential }) => credential.id).sort()).toEqual(['first', 'second'])
    })

    it('matches by mail host when the app sends no address', () => {
      const target = mailbox('target', 'info@example.test', { url: 'https://sv1.mail.example/webmail' })
      const unrelated = mailbox('unrelated', 'info@other.test', { url: 'https://mail.other.test/' })
      expect(candidatesForPending([unrelated, target], request('', ['sv1.mail.example']))?.candidates
        .map(({ credential }) => credential.id)).toEqual(['target'])
      expect(candidatesForPending([target], request('', ['mail.example']))?.candidates).toEqual([])
    })

    it('still ignores purposes the desktop app does not handle', () => {
      expect(candidatesForPending([], { ...request('info@example.test'), purpose: 'mail_password_rotation' })).toBeNull()
    })
  })

  it('exposes only the item name and nested path for a multiple-candidate choice', () => {
    const candidate = entry({
      id: 'named',
      title: 'Mail-Thunder',
      fields: [
        { id: 'username', label: 'ID', purpose: 'username', value: 'private-user', sensitive: true, autofill: true },
        { id: 'password', label: 'パスワード', purpose: 'password', value: 'private-password', sensitive: true, autofill: true },
      ],
    })
    const visible = publicAppUnlockCandidates([candidate], {
      ...handoff,
      match: { ...handoff.match, profileHint: '個人' },
    })
    expect(visible).toEqual([{ id: 'named:password', title: 'Mail-Thunder — パスワード', path: '個人 / Mail-Thunder / パスワード' }])
    expect(JSON.stringify(visible)).not.toContain('private-user')
    expect(JSON.stringify(visible)).not.toContain('private-password')
  })
})

describe('app signature handoff', () => {
  const request = { ...handoff, purpose: 'app_signature' as const, match: { email: '', hosts: [] }, message: '注文 42 を確定する' }

  it('is accepted only with readable text, and text only with this purpose', () => {
    expect(validPending(request)).toBe(true)
    expect(validPending({ ...request, message: undefined })).toBe(false)
    expect(validPending({ ...request, message: '見えない\u202e字' })).toBe(false)
    expect(validPending({ ...request, purpose: 'app_unlock', match: { hosts: [], profileHint: '個人' } })).toBe(false)
  })

  it('never uses a vault item and never runs without a person, whatever was allowed before', () => {
    const found = candidatesForPending([entry({ id: 'one', title: 'Mail-Thunder' })], request)!
    expect(found.candidates).toHaveLength(1)
    expect(JSON.stringify(found.candidates)).not.toContain('Mail-Thunder')
    const identity = { path: 'C:/app.exe', sha256: 'a'.repeat(64) }
    const grant = { id: 'g', appId: request.appId, entryId: found.candidates[0]!.credential.id, entrySpace: 'personal',
      purpose: 'app_signature', binaryPath: identity.path, binarySha256: identity.sha256, createdAt: '2026-12-28T00:00:00.000Z' }
    const allowed = [{ credential: { ...found.candidates[0]!.credential, space: 'personal' as const } }]
    expect(shouldAutoDeliverHandoff({ ...request, appIdentity: identity }, allowed, [grant as unknown as AppGrant])).toBe(false)
  })

  it('shows the program that asked, and never a name made to mislead', () => {
    const identity = { path: 'C:/app.exe', sha256: 'a'.repeat(64) }
    expect(signatureRequest({ ...request, displayName: 'Sample', appIdentity: identity }))
      .toEqual({ displayName: 'Sample', signature: { appId: request.appId, message: request.message, executable: 'C:/app.exe' } })
    expect(signatureRequest({ ...request, displayName: 'Bank\u202egpj', appIdentity: null }))
      .toEqual({ displayName: request.appId, signature: { appId: request.appId, message: request.message, executable: null } })
    expect(signatureRequest({ ...request, displayName: 'Bank\n確認済み' }).displayName).toBe(request.appId)
  })

  it('has no credential to send', () => {
    const found = candidatesForPending([], request)!
    expect(() => credentialDeliveryArguments(request, found.candidates[0]!.credential)).toThrow('APP_SIGNATURE_HAS_NO_CREDENTIAL')
  })
})
