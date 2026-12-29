import { renderToStaticMarkup } from 'react-dom/server'
import { expect, it } from 'vitest'
import { SiteRotationPanel } from './SiteRotationPanel'
import { beginSiteRotation, markChangePageOpened } from '../features/vault/siteRotation'
import type { VaultEntry } from '../features/vault/types'

it('保留中は旧値の入力方法を伝え、生成した値と確認前の採用操作を表示しない', () => {
  const url = 'https://rotation.test'
  const entry: VaultEntry = { id: crypto.randomUUID(), kind: 'login', title: '試験', parentId: null, description: '',
    space: 'personal', environment: 'local', ownerLabel: '', tags: [], favorite: false, updatedAt: new Date().toISOString(),
    url, fields: [{ id: 'pw', label: 'パスワード', purpose: 'password', sensitive: true, autofill: true, value: crypto.randomUUID() }] }
  const pending = beginSiteRotation(entry, 'password')
  const html = renderToStaticMarkup(<SiteRotationPanel entry={pending} current={() => pending}
    save={async () => { throw new Error('描画中に保存しません') }} />)
  expect(html.includes('現在のパスワード')).toBe(true)
  expect(html.includes('新しい値でログインできたので採用')).toBe(false)
  expect(html.includes(pending.siteRotation!.next)).toBe(false)
  expect(html.includes(pending.siteRotation!.previous)).toBe(false)
})

const login = (url: string, space: VaultEntry['space']): VaultEntry => ({ id: crypto.randomUUID(), kind: 'login', title: '本物のサイト',
  parentId: null, description: '', space, environment: 'cloud', ownerLabel: '', tags: [], favorite: false,
  updatedAt: new Date().toISOString(), url, fields: [
    { id: 'id', label: 'ID', purpose: 'username', sensitive: false, autofill: true, value: 'someone' },
    { id: 'pw', label: 'パスワード', purpose: 'password', sensitive: true, autofill: true, value: crypto.randomUUID() }] })
const render = (entry: VaultEntry) => renderToStaticMarkup(<SiteRotationPanel entry={entry} current={() => entry}
  save={async () => { throw new Error('描画中に保存しません') }} />)

it('試験サイトでない https のサイトの個人の項目で、パスワードの変更を始められる', () => {
  const html = render(login('https://accounts.example.com/login', 'personal'))
  expect(html.includes('パスワードを変更')).toBe(true)
  expect(html.includes('https://accounts.example.com')).toBe(true)
  expect(render(login('http://accounts.example.com/login', 'personal'))).toBe('')
})

it('共有の項目は保留を作らず、変更のページを開いて編集で直す案内を出す', () => {
  const html = render(login('https://accounts.example.com/login', 'shared'))
  expect(html.includes('変更のページを開く')).toBe(true)
  expect(html.includes('編集')).toBe(true)
  expect(html.includes('パスワードを変更</button>')).toBe(false)
})

it('拡張に届かない所では、ページを開いた後に値の写しと採用のボタンを出し、値そのものは出さない', () => {
  const pending = beginSiteRotation(login('https://accounts.example.com/login', 'personal'), 'password')
  const before = render(pending)
  expect(before.includes('変更のページを開く')).toBe(true)
  expect(before.includes('新しい値でログインできたので採用')).toBe(false)
  const opened = markChangePageOpened(pending, pending.siteRotation!.id)
  const html = render(opened)
  expect(html.includes('今のパスワードをコピー')).toBe(true)
  expect(html.includes('新しいパスワードをコピー')).toBe(true)
  expect(html.includes('新しい値でログインできたので採用')).toBe(true)
  expect(html.includes(pending.siteRotation!.next)).toBe(false)
  expect(html.includes(pending.siteRotation!.previous)).toBe(false)
})
