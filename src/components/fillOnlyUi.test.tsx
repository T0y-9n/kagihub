import { renderToStaticMarkup } from 'react-dom/server'
import { describe, expect, it } from 'vitest'
import { DetailPane } from './DetailPane'
import { EntryDialog } from './EntryDialog'
import { draftToEntry } from '../features/vault/entryDraft'
import type { VaultEntry } from '../features/vault/types'

const NOTICE = '画面と写しから隠す。技術的に完全に防ぐ物ではない'

function sharedLogin(fillOnly: boolean): VaultEntry {
  return {
    id: crypto.randomUUID(), parentId: null, kind: 'login', title: '請求の窓口', url: 'https://care-office.test/login',
    description: '', ownerLabel: '', environment: 'cloud', space: 'shared', tags: [], favorite: false,
    updatedAt: new Date().toISOString(), ...(fillOnly ? { fillOnly: true } : {}),
    fields: [
      { id: 'u', label: 'ログインID', purpose: 'username', value: 'office-staff', sensitive: false, autofill: true },
      { id: 'p', label: 'パスワード', purpose: 'password', value: crypto.randomUUID(), sensitive: true, autofill: true },
      { id: 't', label: 'ワンタイム', purpose: 'otp-secret', value: `otpauth://totp/care?secret=${crypto.randomUUID().replace(/[^a-f]/g, '').toUpperCase()}`, sensitive: true, autofill: true },
      { id: 'n', label: '秘密のメモ', purpose: 'text', value: crypto.randomUUID(), sensitive: true, autofill: false },
    ],
  }
}

function sharedItem(kind: 'wifi' | 'env', fields: VaultEntry['fields']): VaultEntry {
  return { ...sharedLogin(true), kind, url: '', fields }
}

function detail(entry: VaultEntry, secretsHidden: boolean): string {
  return renderToStaticMarkup(<DetailPane entry={entry} allEntries={[entry]} mode="advanced" secretsHidden={secretsHidden}
    onEdit={() => {}} onDelete={() => {}} onDuplicate={() => {}} onShareLink={() => {}} onHistory={() => {}}
    envOs={{ computer: 'PC-A', busy: false, onRegister: () => {}, onUnregister: () => {} }} />)
}

describe('詳細の欄（書けない員が入力だけの項目を開いたとき）', () => {
  it('パスワード・TOTP・秘密の欄に目・コピー・大きく表示のボタンを出さない', () => {
    const entry = sharedLogin(true)
    const html = detail(entry, true)
    for (const label of ['パスワード', 'ワンタイム', '秘密のメモ']) {
      expect(html).not.toContain(`${label}を表示`)
      expect(html).not.toContain(`${label}をコピー`)
      expect(html).not.toContain(`${label}を大きく表示`)
    }
    expect(html).not.toContain('totp-detail')
    for (const field of entry.fields.filter(field => field.sensitive)) expect(html).not.toContain(field.value)
  })

  it('ユーザー名・URL・名前は見えて、ユーザー名はコピーできる', () => {
    const html = detail(sharedLogin(true), true)
    expect(html).toContain('請求の窓口')
    expect(html).toContain('https://care-office.test/login')
    expect(html).toContain('office-staff')
    expect(html).toContain('ログインIDをコピー')
    expect(html).toContain('拡張で入力できます')
  })

  it('複製のボタンを出さない（写しの口を塞ぐ）', () => {
    expect(detail(sharedLogin(true), true)).not.toContain('写しを作る')
    expect(detail(sharedLogin(true), false)).toContain('写しを作る')
  })

  it('リンクで渡すボタンを出さない（値をリンクで外へ出す口を塞ぐ）', () => {
    expect(detail(sharedLogin(true), true)).not.toContain('期限と回数つきのリンクで渡す')
    expect(detail(sharedLogin(false), false)).toMatch(/<button[^>]*title="期限と回数つきのリンクで渡す"[^>]*>/)
  })

  it('書ける人にも、入力だけの項目のリンクで渡すは押せず、理由が見える', () => {
    const html = detail(sharedLogin(true), false)
    const button = html.match(/<button[^>]*>(?:(?!<\/button>).)*リンクで渡す<\/button>/)?.[0] ?? ''
    expect(button).toContain('disabled=""')
    expect(button).toContain('title="入力だけの項目はリンクで渡せません"')
    // An ordinary item keeps the button pressable.
    const ordinary = detail(sharedLogin(false), false).match(/<button[^>]*>(?:(?!<\/button>).)*リンクで渡す<\/button>/)?.[0] ?? ''
    expect(ordinary).not.toContain('disabled=""')
  })

  it('Wi-Fi の QR と OS への登録を出さない', () => {
    const wifi = sharedItem('wifi', [
      { id: 's', label: 'SSID', purpose: 'wifi-ssid', value: 'care-net', sensitive: false, autofill: false },
      { id: 'w', label: 'Wi-Fiのパスワード', purpose: 'wifi-password', value: crypto.randomUUID(), sensitive: true, autofill: false },
    ])
    expect(detail(wifi, true)).not.toContain('wifi-connection-qr-section')
    expect(detail(wifi, false)).toContain('wifi-connection-qr-section')
    const env = sharedItem('env', [
      { id: 'e', label: '名前', purpose: 'env-name', value: 'CARE_API', sensitive: false, autofill: false },
      { id: 'v', label: '値', purpose: 'env-value', value: crypto.randomUUID(), sensitive: true, autofill: false },
    ])
    expect(detail(env, true)).not.toContain('OS に登録する')
    expect(detail(env, false)).toContain('OS に登録する')
  })

  it('書ける者には今まで通り目・コピー・大きく表示を出す', () => {
    const html = detail(sharedLogin(true), false)
    expect(html).toContain('パスワードを表示')
    expect(html).toContain('パスワードをコピー')
  })
})

describe('編集の窓の「入力だけ」の印', () => {
  const render = (entry: VaultEntry | undefined, canMarkFillOnly: boolean) => renderToStaticMarkup(
    <EntryDialog entry={entry} parentId={null} allEntries={entry ? [entry] : []} currentSpace="shared" mode="simple"
      canMarkFillOnly={canMarkFillOnly} onSave={draftToEntry} onClose={() => {}} />)

  it('書ける者には共有の項目に印の欄と説明を出す', () => {
    const html = render(sharedLogin(true), true)
    expect(html).toContain('入力だけ許す')
    expect(html).toContain(NOTICE)
    expect(html).toMatch(/<label[^>]*><input[^>]*type="checkbox"[^>]*checked=""[^>]*><span>入力だけ許す[^<]*<\/span><\/label><small[^>]*>画面と写しから隠す/u)
    const descriptionId = html.match(/<input[^>]*aria-describedby="([^"]+)"[^>]*checked=""/u)?.[1]
    expect(descriptionId).toBeTruthy()
    expect(html).toContain(`id="${descriptionId}"`)
  })

  it('書けない員には印の欄を出さない', () => {
    expect(render(sharedLogin(true), false)).not.toContain('入力だけ許す')
  })
})
