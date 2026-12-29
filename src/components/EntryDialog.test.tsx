import { renderToStaticMarkup } from 'react-dom/server'
import { describe, expect, it } from 'vitest'
import { EntryDialog, totpMessage } from './EntryDialog'
import { ADDITIONAL_FIELD_GROUPS, createCredentialField } from './additionalFieldCatalog'
import { placementLabelFor } from '../features/vault/serverInstallDest'
import { draftToEntry } from '../features/vault/entryDraft'
import { templateFieldsFor, upsertItemTemplate } from '../features/vault/itemTemplates'
import { canAddFieldWithName, hasPlacementNameCollision, isPlacementField, isValidPlacementField, removeSourceAndPlacementFields,
  additionalFieldsFromEntry, placementLinksFromEntry, renameSourceAndPlacementLabels } from './placementFieldLinks'
import type { VaultEntry } from '../features/vault/types'

function entry(sequence = '{USERNAME}{TAB}{PASSWORD}'): VaultEntry {
  return {
    id: 'entry-a', parentId: null, kind: 'login', title: 'Portal', description: '', environment: 'cloud',
    ownerLabel: '', url: 'https://portal.example/login',
    urlRules: [{ id: 'url-a', url: 'https://portal.example/login', mode: 'exact' }],
    fields: [
      { id: 'username', label: 'ID', purpose: 'username', value: 'user', sensitive: false, autofill: true },
      { id: 'password', label: 'Password', purpose: 'password', value: 'secret', sensitive: true, autofill: true },
    ],
    autoTypeRules: [{ id: 'macro-a', urlRuleId: 'url-a', sequence, enabled: true }],
    tags: [], favorite: false, updatedAt: '', space: 'shared',
  }
}

it('登録の窓の中に自分の型の段と管理入口を出す', () => {
  const templates = upsertItemTemplate([], { id: crypto.randomUUID(), name: '介護保険の事業所', icon: 'heart', baseKind: 'note', fields: [] }, new Date().toISOString())
  const html = renderToStaticMarkup(<EntryDialog parentId={null} allEntries={[]} currentSpace="personal" mode="simple"
    itemTemplates={{ personal: templates, shared: [] }} onSave={draftToEntry} onClose={crypto.randomUUID} />)

  expect(html).toContain('自分の型')
  expect(html).toContain('型を作る・直す')
  expect(html).toContain('介護保険の事業所')
})

it('秘密のメモを基にした型の追加欄を種類に合う入力欄で開く', () => {
  const template = upsertItemTemplate([], {
    id: crypto.randomUUID(), name: '介護保険の事業所', icon: 'heart', baseKind: 'note',
    fields: [
      { id: crypto.randomUUID(), label: '指定日', type: 'date', sensitive: false, autofill: false },
      { id: crypto.randomUUID(), label: '事業所番号', type: 'number', sensitive: false, autofill: false },
      { id: crypto.randomUUID(), label: '伏せる担当者', type: 'text', sensitive: true, autofill: false },
    ],
  }, new Date().toISOString())[0]!
  const password = ''
  const entry = draftToEntry({
    kind: 'note', templateId: template.id, title: '介護保険の事業所', url: '', username: '', password, parentId: null,
    additionalFields: templateFieldsFor(template), description: '', environment: 'other', ownerLabel: '', tags: '', favorite: false, space: 'personal',
  })
  const html = renderToStaticMarkup(<EntryDialog entry={entry} parentId={null} allEntries={[entry]} currentSpace="personal" mode="simple"
    itemTemplates={{ personal: [template], shared: [] }} onSave={draftToEntry} onClose={crypto.randomUUID} />)

  expect(html).toMatch(/指定日[\s\S]*?<input type="date"/)
  expect(html).toMatch(/事業所番号[\s\S]*?<input type="number"/)
  expect(html).toMatch(/伏せる担当者[\s\S]*?<input type="password"/)
  expect(html).toContain('この項目から型を作る')
})

describe('EntryDialog Auto-Type editor', () => {
  it('shows the saved Steam shape and keeps the numeric shape as the default', () => {
    const steam = entry()
    steam.fields.push({
      id: 'steam-otp', label: 'ワンタイム', purpose: 'otp-secret',
      value: 'otpauth://totp/Steam:test?secret=63BEDWCQZKTQWPESARIERL5DTTQFCJTK&issuer=Steam&encoder=steam',
      sensitive: true, autofill: true,
    })
    const steamHtml = renderToStaticMarkup(<EntryDialog entry={steam} parentId={null} allEntries={[steam]}
      currentSpace="shared" mode="simple" onSave={() => undefined} onClose={() => undefined} />)
    const freshHtml = renderToStaticMarkup(<EntryDialog parentId={null} allEntries={[]}
      currentSpace="personal" mode="simple" onSave={() => undefined} onClose={() => undefined} />)

    expect(steamHtml).toContain('aria-label="ワンタイムコードの形式"')
    expect(steamHtml).toMatch(/<option value="steam" selected="">Steam<\/option>/u)
    expect(steamHtml).not.toContain('aria-invalid="true"')
    expect(freshHtml).toMatch(/<option value="numeric" selected="">数字<\/option>/u)
  })

  it('keeps the hand-set TOTP digits, period and algorithm in a folded details section', () => {
    const chosen = entry()
    chosen.fields.push({
      id: 'chosen-otp', label: 'ワンタイム', purpose: 'otp-secret',
      value: 'otpauth://totp/Lab:operator?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZA&algorithm=SHA256&digits=7&period=60',
      sensitive: true, autofill: true,
    })
    const chosenHtml = renderToStaticMarkup(<EntryDialog entry={chosen} parentId={null} allEntries={[chosen]}
      currentSpace="shared" mode="simple" onSave={() => undefined} onClose={() => undefined} />)
    const freshHtml = renderToStaticMarkup(<EntryDialog parentId={null} allEntries={[]}
      currentSpace="personal" mode="simple" onSave={() => undefined} onClose={() => undefined} />)

    // Folded by default so the one-line field does not grow.
    expect(freshHtml).toMatch(/<details class="totp-advanced"><summary>詳しい設定<\/summary>/u)
    expect(freshHtml).toMatch(/aria-label="ワンタイムコードの桁数"[^>]*>[\s\S]*?<option value="6" selected="">6桁<\/option>/u)
    expect(freshHtml).toMatch(/<input[^>]*aria-label="ワンタイムコードの期間（秒）"[^>]*value="30"/u)
    expect(freshHtml).toMatch(/aria-label="ワンタイムコードのアルゴリズム"[^>]*>[\s\S]*?<option value="SHA1" selected="">SHA1<\/option>/u)

    expect(chosenHtml).toMatch(/<option value="7" selected="">7桁<\/option>/u)
    expect(chosenHtml).toMatch(/<input[^>]*aria-label="ワンタイムコードの期間（秒）"[^>]*value="60"/u)
    expect(chosenHtml).toMatch(/<option value="SHA256" selected="">SHA256<\/option>/u)
    expect(chosenHtml).not.toContain('aria-invalid="true"')
  })

  it('does not offer the hand-set TOTP details for the fixed Steam shape', () => {
    const steam = entry()
    steam.fields.push({
      id: 'steam-otp', label: 'ワンタイム', purpose: 'otp-secret',
      value: 'otpauth://totp/Steam:test?secret=63BEDWCQZKTQWPESARIERL5DTTQFCJTK&issuer=Steam&encoder=steam',
      sensitive: true, autofill: true,
    })
    const steamHtml = renderToStaticMarkup(<EntryDialog entry={steam} parentId={null} allEntries={[steam]}
      currentSpace="shared" mode="simple" onSave={() => undefined} onClose={() => undefined} />)
    expect(steamHtml).not.toContain('totp-advanced')
  })

  it('shows the optional expiry date and its common choices for every item', () => {
    const html = renderToStaticMarkup(<EntryDialog entry={{ ...entry(), expiresAt: '2027-04-05' }} parentId={null}
      allEntries={[]} currentSpace="shared" mode="simple" onSave={() => undefined} onClose={() => undefined} />)
    expect(html).toMatch(/有効期限（任意）<input type="date"[^>]*value="2027-04-05"/u)
    for (const label of ['30日後', '90日後', '1年後', 'なし']) expect(html).toContain(`>${label}</button>`)
  })

  it('offers bank fields that go to sites, and a per-field switch for sending a field to sites', () => {
    const bank = ADDITIONAL_FIELD_GROUPS.find((group) => group.label === '銀行')
    expect(bank?.fields.map((field) => [field.label, field.sensitive, field.autofill])).toEqual([['暗証番号', true, true], ['確認番号', true, true]])
    const withFields: VaultEntry = { ...entry(), fields: [...entry().fields,
      { id: 'pin', label: '暗証番号', purpose: 'secret', value: '', sensitive: true, autofill: true },
      { id: 'answer', label: '秘密の質問の答え', purpose: 'secret', value: '', sensitive: true, autofill: false }] }
    const html = renderToStaticMarkup(<EntryDialog entry={withFields} parentId={null} allEntries={[withFields]}
      currentSpace="shared" mode="simple" onSave={() => undefined} onClose={() => undefined} />)
    expect(html).toMatch(/<input type="checkbox" aria-label="暗証番号をサイトへ入力する" checked=""/)
    expect(html).toMatch(/<input type="checkbox" aria-label="秘密の質問の答えをサイトへ入力する"\/>/)
  })

  it('shows the single macro editor and safe token examples only in advanced login mode', () => {
    const html = renderToStaticMarkup(<EntryDialog entry={entry()} parentId={null} allEntries={[entry()]}
      currentSpace="shared" mode="advanced" onSave={() => undefined} onClose={() => undefined} />)
    expect(html).toContain('Auto-Type（任意）')
    expect(html).toContain('窓の題（任意）')
    expect(html).toContain('例：*会計*')
    expect(html).toContain('{USERNAME}{TAB}{PASSWORD}')
    expect(html).toContain('{WAIT:250}')
    expect(html).toContain('{USERNAME}{ENTER}{PASSWORD}{ENTER}{TOTP}{ENTER}')
    expect(html).toContain('{S:欄の名前}')
    expect(html).toContain('「サイトへ入力する」')
    expect(html).toContain('OAuth／IdP origin')
    expect(html).toContain('ワンタイムコード (TOTP)')
    expect(html).not.toContain('aria-invalid="true"')

    const simple = renderToStaticMarkup(<EntryDialog entry={entry()} parentId={null} allEntries={[entry()]}
      currentSpace="shared" mode="simple" onSave={() => undefined} onClose={() => undefined} />)
    expect(simple).not.toContain('Auto-Type（任意）')
    expect(simple).not.toContain('OAuth／IdP origin')
    expect(simple).toContain('ワンタイムコード (TOTP)')
  })

  it('renders a validator error and invalid state for a forbidden token', () => {
    const html = renderToStaticMarkup(<EntryDialog entry={entry('{USERNAME}{CLICK}{PASSWORD}')} parentId={null}
      allEntries={[]} currentSpace="shared" mode="advanced" onSave={() => undefined} onClose={() => undefined} />)
    expect(html).toContain('aria-invalid="true"')
    expect(html).toContain('使えるのは')
    expect(html).toContain('role="alert"')
    expect(html).toContain('disabled=""')
  })

  it('accepts a multi-stage TOTP macro when the entry has an otp-secret field', () => {
    const withTotp = entry('{USERNAME}{ENTER}{PASSWORD}{ENTER}{TOTP}{ENTER}')
    withTotp.fields.push({ id: 'otp', label: 'TOTP', purpose: 'otp-secret', value: 'otpauth://totp/x?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ', sensitive: true, autofill: true })
    const html = renderToStaticMarkup(<EntryDialog entry={withTotp} parentId={null}
      allEntries={[]} currentSpace="shared" mode="advanced" onSave={() => undefined} onClose={() => undefined} />)
    expect(html).not.toContain('aria-invalid="true"')
    const withoutTotp = renderToStaticMarkup(<EntryDialog entry={entry('{USERNAME}{ENTER}{PASSWORD}{ENTER}{TOTP}{ENTER}')} parentId={null}
      allEntries={[]} currentSpace="shared" mode="advanced" onSave={() => undefined} onClose={() => undefined} />)
    expect(withoutTotp).toContain('{TOTP} を使うには')
  })
})

describe('EntryDialog server credential field catalog', () => {
  it('renames only destinations linked to the renamed source when the new name already exists', () => {
    const fields = [
      { id: 'old-secret', label: '古い鍵', purpose: 'secret' as const, value: 'one', sensitive: true, autofill: false },
      { id: 'existing-secret', label: 'APIキー', purpose: 'secret' as const, value: 'two', sensitive: true, autofill: false },
      { id: 'old-dest', label: placementLabelFor('古い鍵'), purpose: 'text' as const, value: 'one@host:/tmp/one', sensitive: false, autofill: false },
      { id: 'existing-dest', label: placementLabelFor('APIキー'), purpose: 'text' as const, value: 'two@host:/tmp/two', sensitive: false, autofill: false },
    ]
    const renamed = renameSourceAndPlacementLabels(fields, { 'old-dest': 'old-secret' }, 'old-secret', 'APIキー', fields.filter((field) => !field.label.startsWith('配置先')))
    expect(renamed.find((field) => field.id === 'old-dest')?.label).toBe('配置先 ')
    expect(renamed.find((field) => field.id === 'existing-dest')?.label).toBe(placementLabelFor('APIキー'))
  })

  it('blocks renaming a secret to an existing name when that name already has a destination', () => {
    const fields = [
      { id: 'secret-a', label: '古い鍵', purpose: 'secret' as const, value: 'fixture-a', sensitive: true, autofill: false },
      { id: 'secret-b', label: 'APIキー', purpose: 'secret' as const, value: '', sensitive: true, autofill: false },
      { id: 'dest-b', label: placementLabelFor('APIキー'), purpose: 'text' as const, value: 'user@host:/tmp/key', sensitive: false, autofill: false },
    ]
    expect(hasPlacementNameCollision(fields, fields.filter((field) => !field.label.startsWith('配置先')), 'secret-a', 'APIキー')).toBe(true)
  })

  it('blocks adding a duplicate source name while preserving an existing destination', () => {
    const source = { id: 'secret', label: 'APIキー', purpose: 'secret' as const, value: '', sensitive: true, autofill: false }
    const destination = { id: 'dest', label: placementLabelFor('APIキー'), purpose: 'text' as const,
      value: 'user@host:/tmp/key', sensitive: false, autofill: false }
    expect(canAddFieldWithName([source, destination], [source], 'APIキー', {})).toBe(false)
  })

  it('allows another destination for the same uniquely named source', () => {
    const source = { id: 'secret', label: 'APIキー', purpose: 'secret' as const, value: 'fixture', sensitive: true, autofill: false }
    const destination = { id: 'dest-a', label: placementLabelFor('APIキー'), purpose: 'text' as const,
      value: 'user@host:/tmp/a', sensitive: false, autofill: false }
    expect(canAddFieldWithName([source, destination], [source], '配置先 APIキー', { 'dest-a': 'secret' }, 'secret')).toBe(true)
  })

  it('requires a placement to match exactly one non-OTP source and a valid non-secret destination', () => {
    const source = { id: 'secret', label: 'APIキー', purpose: 'secret' as const, value: 'fixture', sensitive: true, autofill: false }
    const destination = { id: 'dest', label: placementLabelFor('APIキー'), purpose: 'text' as const,
      value: 'user@host:/tmp/key', sensitive: false, autofill: false }
    expect(isValidPlacementField(destination, [source])).toBe(true)
    expect(isValidPlacementField(destination, [])).toBe(false)
    expect(isValidPlacementField({ ...destination, sensitive: true }, [source])).toBe(false)
    expect(isValidPlacementField(destination, [source, { ...source, id: 'otp', purpose: 'otp-secret' }])).toBe(false)
  })

  it('keeps every destination linked to one unique secret when its name changes', () => {
    const fields = [
      { id: 'secret', label: '古い鍵', purpose: 'secret' as const, value: 'fixture', sensitive: true, autofill: false },
      { id: 'dest-a', label: placementLabelFor('古い鍵'), purpose: 'text' as const, value: 'one@host:/tmp/one', sensitive: false, autofill: false },
      { id: 'dest-b', label: placementLabelFor('古い鍵'), purpose: 'text' as const, value: 'one@host:/tmp/two', sensitive: false, autofill: false },
    ]
    const renamed = renameSourceAndPlacementLabels(fields, { 'dest-a': 'secret', 'dest-b': 'secret' }, 'secret', '新しい鍵', fields.filter((field) => !field.label.startsWith('配置先')))
    expect(renamed.filter((field) => field.id.startsWith('dest-')).map((field) => field.label)).toEqual([
      placementLabelFor('新しい鍵'), placementLabelFor('新しい鍵'),
    ])
  })

  it('does not invalidate another secret’s destination when removing a duplicate name', () => {
    const fields = [
      { id: 'secret-a', label: 'APIキー', purpose: 'secret' as const, value: 'a', sensitive: true, autofill: false },
      { id: 'secret-b', label: 'APIキー', purpose: 'secret' as const, value: 'b', sensitive: true, autofill: false },
      { id: 'dest-b', label: placementLabelFor('APIキー'), purpose: 'text' as const, value: 'user@host:/tmp/key', sensitive: false, autofill: false },
    ]
    const remaining = removeSourceAndPlacementFields(fields, { 'dest-b': 'secret-b' }, 'secret-a')
    expect(remaining.map((field) => field.id)).toEqual(['secret-b', 'dest-b'])
    expect(remaining.find((field) => field.id === 'dest-b')?.label).toBe(placementLabelFor('APIキー'))
  })

  it('groups every prescribed field under its exact heading and keeps catalog metadata out of CredentialField', () => {
    expect(ADDITIONAL_FIELD_GROUPS.map((group) => group.label)).toEqual([
      'ログイン・メール', 'API・トークン', 'クラウド', '鍵・証明書', '銀行', '回復・認証', '接続', 'ライセンス', '置き先', '任意',
    ])
    const labels = ADDITIONAL_FIELD_GROUPS.flatMap((group) => group.fields.map((field) => field.label))
    expect(labels).toEqual([
      'メールアドレス', 'アカウントID', '組織／テナント', 'Webメール追加URL', 'IMAPサーバー', 'IMAPポート', 'IMAP暗号方式',
      'SMTPサーバー', 'SMTPポート', 'SMTP暗号方式', 'SMTPユーザー名', 'SMTPパスワード',
      'APIキー', 'APIシークレット', 'アクセストークン', 'シークレットトークン', 'リフレッシュトークン',
      '個人用アクセストークン', 'Bearerトークン', 'クライアントID', 'クライアントシークレット',
      'Webhookの署名シークレット', '署名の鍵', 'アクセスキーID', 'シークレットアクセスキー', 'サービスアカウントの鍵（JSON）',
      'SSHの秘密鍵', '秘密鍵（PEM）', '鍵のパスフレーズ', '証明書（PEM）', '暗号化の鍵', '暗証番号', '確認番号', '回復コード',
      'PIN・暗証番号', '秘密の質問の答え', 'データベースのパスワード', '接続文字列', 'Wi-Fiのパスワード',
      'VPNの事前共有鍵', '管理画面のパスワード', 'ライセンスキー', 'プロダクトキー', '任意のテキスト', '任意の秘密項目',
    ])
    const allFields = ADDITIONAL_FIELD_GROUPS.flatMap((group) => group.fields)
    // Secrets stay out of sites, except the bank group the user asked to be filled (2026-12-01 10:11 / 10:13).
    const bankLabels = ['暗証番号', '確認番号']
    expect(allFields.filter((field) => field.sensitive).every((field) => field.purpose === 'secret' && field.autofill === bankLabels.includes(field.label))).toBe(true)
    expect(allFields.filter((field) => field.multiline).map((field) => field.label)).toEqual([
      'サービスアカウントの鍵（JSON）', 'SSHの秘密鍵', '秘密鍵（PEM）', '証明書（PEM）', '回復コード', '任意の秘密項目',
    ])
    expect(createCredentialField(allFields.find((field) => field.label === 'APIキー')!, 'api-id')).toEqual({
      id: 'api-id', label: 'APIキー', purpose: 'secret', value: '', sensitive: true, autofill: false,
    })
    expect(createCredentialField(allFields.find((field) => field.label === '証明書（PEM）')!, 'cert-id')).toEqual({
      id: 'cert-id', label: '証明書（PEM）', purpose: 'text', value: '', sensitive: false, autofill: false,
    })
  })

  it('renders existing secret fields as concealed multiline controls and exposes the placement selector', () => {
    const withSecret = { ...entry(), fields: [...entry().fields,
      { id: 'api', label: 'APIキー', purpose: 'secret' as const, value: 'line one\nline two', sensitive: true, autofill: false },
      { id: 'cert', label: '証明書（PEM）', purpose: 'text' as const, value: 'certificate line 1\ncertificate line 2', sensitive: false, autofill: false }] }
    const html = renderToStaticMarkup(<EntryDialog entry={withSecret} parentId={null} allEntries={[withSecret]}
      currentSpace="shared" mode="simple" onSave={() => undefined} onClose={() => undefined} />)
    expect(html).toContain('class="secret-multiline"')
    expect(html).toContain('aria-label="APIキー の秘密"')
    expect(html).toContain('line one\nline two')
    expect(html).toContain('class="multiline-field"')
    expect(html).toContain('certificate line 1\ncertificate line 2')
    expect(html).toContain('配置先（サーバのファイル）')
    expect(html).toContain('秘密項目から選ぶ')
    const placementChoices = html.match(/class="placement-field-choices"[\s\S]*?<\/div>/)?.[0] ?? ''
    expect(placementChoices).toContain('APIキー')
    expect(placementChoices).toContain('パスワード')
    expect(placementChoices).not.toContain('Password')
  })

  it('warns when a placement field contains a value outside the registered destination format', () => {
    const source = { id: 'api', label: 'APIキー', purpose: 'secret' as const, value: 'secret', sensitive: true, autofill: false }
    const destination = { id: 'dest', label: placementLabelFor(source.label), purpose: 'text' as const,
      value: 'Admin@host:/home/user/../secret', sensitive: false, autofill: false }
    const current = { ...entry(), fields: [...entry().fields, source, destination] }
    const html = renderToStaticMarkup(<EntryDialog entry={current} parentId={null} allEntries={[current]}
      currentSpace="shared" mode="simple" onSave={() => undefined} onClose={() => undefined} />)
    expect(html).toContain('aria-invalid="true"')
    expect(html).toContain('置き先の形式が違います。')
  })

  it('validates NFKC-equivalent destination characters the same way as delivery', () => {
    const destination = { id: 'dest', label: placementLabelFor('APIキー'), purpose: 'text' as const,
      value: 'ｔｅｓｔ－ｕｓｅｒ＠ｆｉｘｔｕｒｅ－ｈｏｓｔ：／ｔｍｐ／ｋｅｙ', sensitive: false, autofill: false }
    const current = { ...entry(), fields: [...entry().fields,
      { id: 'api', label: 'APIキー', purpose: 'secret' as const, value: 'fixture', sensitive: true, autofill: false }, destination] }
    const html = renderToStaticMarkup(<EntryDialog entry={current} parentId={null} allEntries={[current]}
      currentSpace="shared" mode="simple" onSave={() => undefined} onClose={() => undefined} />)
    expect(html).not.toContain('置き先の形式が違います。')
  })

  it('does not expose duplicate secret names as placement choices or bind an old destination to either one', () => {
    const duplicateFields = [
      { id: 'api-a', label: 'APIキー', purpose: 'secret' as const, value: 'first', sensitive: true, autofill: false },
      { id: 'api-b', label: 'APIキー', purpose: 'secret' as const, value: 'second', sensitive: true, autofill: false },
      { id: 'dest', label: placementLabelFor('APIキー'), purpose: 'text' as const,
        value: 'test-user@fixture-host:/tmp/key', sensitive: false, autofill: false },
    ]
    const current = { ...entry(), fields: [...entry().fields, ...duplicateFields] }
    const html = renderToStaticMarkup(<EntryDialog entry={current} parentId={null} allEntries={[current]}
      currentSpace="shared" mode="simple" onSave={() => undefined} onClose={() => undefined} />)
    const placementChoices = html.match(/class="placement-field-choices"[\s\S]*?<\/div>/)?.[0] ?? ''
    expect(placementChoices).not.toContain('APIキー')
    expect(html).toContain('置き先が秘密項目に結び付いていません。')
  })

  it('excludes a secret when a non-secret field has the same name', () => {
    const source = { id: 'api', label: 'APIキー', purpose: 'secret' as const, value: 'fixture', sensitive: true, autofill: false }
    const ordinary = { id: 'note', label: 'APIキー', purpose: 'text' as const, value: 'label collision', sensitive: false, autofill: false }
    const current = { ...entry(), fields: [...entry().fields, source, ordinary] }
    const html = renderToStaticMarkup(<EntryDialog entry={current} parentId={null} allEntries={[current]}
      currentSpace="shared" mode="simple" onSave={() => undefined} onClose={() => undefined} />)
    const placementChoices = html.match(/class="placement-field-choices"[\s\S]*?<\/div>/)?.[0] ?? ''
    expect(placementChoices).not.toContain('APIキー')
    expect(html).toContain('同じ名前の項目があるため、配置先から選べません。')
  })

  it('does not allow renaming a blank PEM field out of its multiline preset', () => {
    const current = { ...entry(), fields: [...entry().fields,
      { id: 'pem', label: '証明書（PEM）', purpose: 'text' as const, value: '', sensitive: false, autofill: false }] }
    const html = renderToStaticMarkup(<EntryDialog entry={current} parentId={null} allEntries={[current]}
      currentSpace="shared" mode="simple" onSave={() => undefined} onClose={() => undefined} />)
    expect(html).toContain('複数行形式を保つため、証明書（PEM）の名前は変更できません。')
    expect(html).toContain('value="証明書（PEM）"')
    expect(html).toContain('aria-readonly="true"')
  })

  it('does not preserve a placement bound to an OTP secret as a server-install source', () => {
    const current = { ...entry(), fields: [...entry().fields,
      { id: 'otp', label: 'OTP秘密', purpose: 'otp-secret' as const, value: 'fixture', sensitive: true, autofill: true },
      { id: 'otp-dest', label: placementLabelFor('OTP秘密'), purpose: 'text' as const,
        value: 'user@host:/tmp/key', sensitive: false, autofill: false }] }
    const html = renderToStaticMarkup(<EntryDialog entry={current} parentId={null} allEntries={[current]}
      currentSpace="shared" mode="simple" onSave={() => undefined} onClose={() => undefined} />)
    expect(html).toContain('置き先が秘密項目に結び付いていません。')
  })

  it('keeps an ordinary field whose label only begins with the placement words', () => {
    const ordinary = { id: 'note', label: '配置先メモ', purpose: 'text' as const,
      value: '通常のメモ', sensitive: false, autofill: false }
    expect(isPlacementField(ordinary)).toBe(false)
    const current = { ...entry(), fields: [...entry().fields, ordinary] }
    const html = renderToStaticMarkup(<EntryDialog entry={current} parentId={null} allEntries={[current]}
      currentSpace="shared" mode="simple" onSave={() => undefined} onClose={() => undefined} />)
    expect(html).toContain('value="配置先メモ"')
    expect(html).not.toContain('置き先の欄名が一意な項目に結び付いていません。')
  })

  it('moves a placement link to the standard name saved for the same primary field', () => {
    const current = { ...entry(), fields: [
      { id: 'username', label: 'ID', purpose: 'username' as const, value: 'user', sensitive: false, autofill: true },
      { id: 'password', label: 'Password', purpose: 'password' as const, value: 'secret', sensitive: true, autofill: true },
      { id: 'dest', label: placementLabelFor('ID'), purpose: 'text' as const,
        value: 'user@host:/tmp/key', sensitive: false, autofill: false },
    ] }
    expect(placementLinksFromEntry(current)).toEqual({ dest: 'username' })
    expect(additionalFieldsFromEntry(current).find((field) => field.id === 'dest')?.label).toBe(placementLabelFor('ログインID'))
  })

  it('does not attach an orphaned destination to a source by its future standard name', () => {
    const current = { ...entry(), fields: [
      { id: 'username', label: 'PW', purpose: 'username' as const, value: 'user', sensitive: false, autofill: true },
      { id: 'password', label: 'Password', purpose: 'password' as const, value: 'secret', sensitive: true, autofill: true },
      { id: 'dest', label: placementLabelFor('パスワード'), purpose: 'text' as const,
        value: 'user@host:/tmp/key', sensitive: false, autofill: false },
    ] }
    expect(placementLinksFromEntry(current)).toEqual({})
    expect(additionalFieldsFromEntry(current).find((field) => field.id === 'dest')?.label).toBe('配置先 ')
  })
})

it('offers existing folders in the current vault without selecting one, and shows tags in simple mode', () => {
  const draft: VaultEntry = { ...entry(), title: '勤怠', space: 'personal', fields: [], url: '', tags: ['出勤'] }
  const group = (title: string, space: VaultEntry['space']): VaultEntry =>
    ({ ...draft, id: crypto.randomUUID(), kind: 'group', title, space, tags: [] })
  const owner = { ...group('青空', 'personal'), categoryKey: '青空' }
  const category = { ...group('社内業務', 'personal'), categoryKey: '青空/業務のシステム', parentId: owner.id }
  const custom = group('現場の帳簿', 'personal')
  const shared = group('共有フォルダー', 'shared')
  const stored = { ...draft, id: crypto.randomUUID(), title: '打刻', parentId: custom.id }
  const sharedLogin = { ...stored, id: crypto.randomUUID(), parentId: shared.id, space: 'shared' as const }
  const allEntries = [draft, owner, category, custom, shared, stored, sharedLogin]
  const html = renderToStaticMarkup(<EntryDialog entry={draft} parentId={null} allEntries={allEntries}
    currentSpace="personal" mode="simple" onSave={() => { throw Error('Unexpected save') }} onClose={() => {}} />)
  const choices = html.match(/<optgroup label="保存先の候補">([\s\S]*?)<\/optgroup>/)?.[1] ?? ''
  expect(choices.includes('青空 / 社内業務')).toBe(true)
  expect(choices.includes('現場の帳簿')).toBe(true)
  expect(choices.includes('共有フォルダー')).toBe(false)
  expect(choices.includes('selected')).toBe(false)
  expect(html.includes('タグ（カンマ区切り）')).toBe(true)
})

it('distinguishes identically named folders below two different login items', () => {
  const login = (title: string): VaultEntry => ({ ...entry(), id: crypto.randomUUID(), title, fields: [] })
  const first = login('勤怠サービス')
  const second = login('経理サービス')
  const folder = (parentId: string): VaultEntry => ({ ...login('個別契約'), kind: 'group', parentId })
  const html = renderToStaticMarkup(<EntryDialog parentId={null} allEntries={[first, second, folder(first.id), folder(second.id)]}
    currentSpace="shared" mode="simple" onSave={() => { throw Error('Unexpected save') }} onClose={() => {}} />)
  expect(html.includes('勤怠サービス / 個別契約')).toBe(true)
  expect(html.includes('経理サービス / 個別契約')).toBe(true)
})

describe('EntryDialog password strength reason (2026-12-02)', () => {
  const withPassword = (value: string): VaultEntry => {
    const base = entry()
    return { ...base, fields: base.fields.map(field => field.purpose === 'password' ? { ...field, value } : field) }
  }
  const render = (item: VaultEntry) => renderToStaticMarkup(<EntryDialog entry={item} parentId={null} allEntries={[item]} currentSpace="shared" mode="simple"
    onSave={draftToEntry} onClose={crypto.randomUUID} />)

  it('names why a keyboard walk is weak in one line under the strength', () => {
    const html = render(withPassword('1qaz2wsx3edc'))
    expect(html).toMatch(/class="inline-strength weak"/)
    expect(html).toMatch(/<span class="strength-reason">弱い理由: [^<]*キーボードの並び[^<]*<\/span>/)
  })

  it('shows no reason line for a strong random password', () => {
    const html = render(withPassword('kT9#vW2!mR4@xQ7$'))
    expect(html).toMatch(/class="inline-strength strong"/)
    expect(html).not.toContain('strength-reason')
  })
})

describe('EntryDialog one-time password errors', () => {
  it('keeps a reason written for people and drops an internal English one', () => {
    expect(totpMessage(new Error('秘密の文字が読めません。'))).toBe('TOTPを取り込めません: 秘密の文字が読めません。')
    expect(totpMessage(new TypeError("Failed to construct 'URL': Invalid URL"))).toBe('TOTPを取り込めません。')
  })
})

describe('EntryDialog concealed multiline fields', () => {
  it('offers a button to look at what was typed', () => {
    const item = { ...entry(), fields: [...entry().fields,
      { id: 'api', label: 'APIキー', purpose: 'secret' as const, value: '', sensitive: true, autofill: false }] }
    const html = renderToStaticMarkup(<EntryDialog entry={item} parentId={null} allEntries={[item]}
      currentSpace="shared" mode="simple" onSave={() => undefined} onClose={() => undefined} />)
    expect(html).toMatch(/<textarea[^>]*class="secret-multiline"[^>]*><\/textarea><button[^>]*aria-label="APIキー の秘密を表示"/)
  })
})
