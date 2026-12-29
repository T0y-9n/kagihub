import { expect, it } from 'vitest'
import { documentFor, viewEntriesFromDocument } from '../../storage/vaultPersistence'
import { buildExtensionCredentials } from '../../integrations/browserExtension'
import type { VaultEntry } from './types'
import { beginSiteRotation, changePasswordUrl, finishSiteRotation, markChangePageOpened, rotationSiteOrigin } from './siteRotation'

const origin = 'https://rotation.test:8443'
function trial(): VaultEntry {
  return {
    id: crypto.randomUUID(), parentId: null, kind: 'login', title: '試験サイト', description: '', ownerLabel: '',
    url: origin + '/account', space: 'personal', environment: 'local', tags: [], favorite: false,
    updatedAt: new Date().toISOString(), fields: (['username', 'password'] as const).map(purpose => ({
      id: crypto.randomUUID(), label: purpose, purpose, sensitive: purpose === 'password', autofill: true, value: crypto.randomUUID(),
    })),
  }
}

for (const purpose of ['username', 'password'] as const) {
  it(purpose + ' の候補を保留し、金庫を開き直して確認した値だけを昇格する', () => {
    const before = trial()
    const pending = beginSiteRotation(before, purpose)
    const next = pending.siteRotation!.next
    expect(pending.fields.every((field, index) => field.value === before.fields[index]!.value)).toBe(true)
    expect(next !== '' && !before.fields.some(field => field.value === next)).toBe(true)
    const document = documentFor('personal', [pending], crypto.randomUUID())
    const reopened = viewEntriesFromDocument(document, 'personal')[0]!
    expect(reopened.siteRotation?.next === next).toBe(true)
    expect(JSON.stringify(buildExtensionCredentials([reopened])).includes(next)).toBe(false)
    expect(() => finishSiteRotation(reopened, reopened.siteRotation!.id, 'confirmed-new')).toThrow()
    const checked = { ...reopened, siteRotation: { ...reopened.siteRotation!, loginFilled: true } }
    const result = finishSiteRotation(checked, reopened.siteRotation!.id, 'confirmed-new')
    expect(result.siteRotation).toBeUndefined()
    expect(result.fields.find(field => field.purpose === purpose)!.value === next).toBe(true)
    expect(result.fields.find(field => field.purpose !== purpose)!.value === before.fields.find(field => field.purpose !== purpose)!.value).toBe(true)
  })
}

it('元の値で使えると確認した場合は保留を取り消せる', () => {
  const before = trial(), pending = beginSiteRotation(before, 'password')
  expect(() => beginSiteRotation(pending, 'password')).toThrow()
  const restored = finishSiteRotation(pending, pending.siteRotation!.id, 'confirmed-old')
  expect(restored.siteRotation).toBeUndefined()
  expect(restored.fields === pending.fields).toBe(true)
})

it('別の項目版・origin・古い操作の確認では上書きしない', () => {
  const pending = beginSiteRotation(trial(), 'username'), id = pending.siteRotation!.id
  const filled = { ...pending, siteRotation: { ...pending.siteRotation!, loginFilled: true } }
  expect(() => finishSiteRotation({ ...filled, url: 'https://other.test/account' }, id, 'confirmed-new')).toThrow()
  expect(() => finishSiteRotation(filled, crypto.randomUUID(), 'confirmed-new')).toThrow()
  const changed = { ...filled, fields: filled.fields.map(field => ({ ...field, value: crypto.randomUUID() })) }
  expect(() => finishSiteRotation(changed, id, 'confirmed-new')).toThrow()
})

// The change is not limited to a configured site: any https site of a personal login item.
it('試験サイトでなくても https のサイトなら扱い、http・URL に ID を含むもの・共有の項目は扱わない', () => {
  expect(rotationSiteOrigin('https://accounts.example.com/login?next=1')).toBe('https://accounts.example.com')
  expect(rotationSiteOrigin(origin + '/account')).toBe(origin)
  // The URL with an ID in it is built from parts so the repository holds no URL with credentials.
  const withId = Object.assign(new URL('https://rotation.test:8443'), { username: 'someone' }).href
  for (const url of ['http://rotation.test', withId, 'not a url', '']) {
    expect(rotationSiteOrigin(url)).toBeNull()
  }
  const elsewhere = { ...trial(), url: 'https://accounts.example.com/login' }
  expect(beginSiteRotation(elsewhere, 'password').siteRotation?.origin).toBe('https://accounts.example.com')
  expect(() => beginSiteRotation({ ...trial(), url: 'http://rotation.test' }, 'password')).toThrow()
  expect(() => beginSiteRotation({ ...trial(), space: 'shared' }, 'password')).toThrow()
})

it('パスワード変更のページは W3C の決まった道 /.well-known/change-password', () => {
  expect(changePasswordUrl('https://accounts.example.com')).toBe('https://accounts.example.com/.well-known/change-password')
  expect(changePasswordUrl(origin)).toBe(origin + '/.well-known/change-password')
})

it('拡張に届かない所では、変更のページを開いた後に本人が確かめて新しい値を採用できる', () => {
  const pending = beginSiteRotation(trial(), 'password'), id = pending.siteRotation!.id
  // Before the change page was opened, the person cannot have changed anything on the site.
  expect(() => finishSiteRotation(pending, id, 'confirmed-new', { personConfirmed: true })).toThrow()
  const opened = markChangePageOpened(pending, id)
  expect(opened.siteRotation?.pageOpened).toBe(true)
  expect(opened.fields).toBe(pending.fields)
  // The person's own confirmation is required: without it the extension's login check is still needed.
  expect(() => finishSiteRotation(opened, id, 'confirmed-new')).toThrow()
  const result = finishSiteRotation(opened, id, 'confirmed-new', { personConfirmed: true })
  expect(result.siteRotation).toBeUndefined()
  expect(result.fields.find(field => field.purpose === 'password')!.value).toBe(pending.siteRotation!.next)
  expect(Date.parse(result.passwordChangedAt!)).toBeGreaterThan(Date.now() - 60_000)
  expect(() => markChangePageOpened(pending, crypto.randomUUID())).toThrow()
})
