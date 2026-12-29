import { renderToStaticMarkup } from 'react-dom/server'
import { describe, expect, it } from 'vitest'
import { DetailPane } from '../../components/DetailPane'
import { EntryDialog } from '../../components/EntryDialog'
import type { VaultEntry } from './types'

function login(title: string, passwordValue: string): VaultEntry {
  return {
    id: crypto.randomUUID(), parentId: null, kind: 'login', title, description: '', environment: 'other', ownerLabel: '',
    url: 'https://reference-ui.example.test/', fields: [
      { id: crypto.randomUUID(), label: 'ログインID', purpose: 'username', value: `${title}-id`, sensitive: false, autofill: true },
      { id: crypto.randomUUID(), label: 'パスワード', purpose: 'password', value: passwordValue, sensitive: true, autofill: true },
    ], tags: [], favorite: false, updatedAt: '2026-12-02T05:00:00.000Z', space: 'personal',
  }
}

describe('field reference controls', () => {
  it('offers the compact reference control beside username and password without exposing candidate values', () => {
    const targetValue = crypto.randomUUID()
    const target = login('参照先', targetValue)
    const source = login('参照元', '')
    const html = renderToStaticMarkup(<EntryDialog entry={source} parentId={null} allEntries={[target, source]}
      currentSpace="personal" mode="simple" onSave={() => undefined} onClose={() => undefined} />)

    expect(html).toContain('aria-label="ログインIDに別の項目の値を使う"')
    expect(html).toContain('aria-label="パスワードに別の項目の値を使う"')
    expect(html).not.toContain(targetValue)
  })

  it('shows the reference label in detail and exposes navigation to the target while the value remains hidden', () => {
    const targetValue = crypto.randomUUID()
    const target = login('参照先', targetValue)
    const source = login('参照元', `{REF:P@I:${target.id}}`)
    const html = renderToStaticMarkup(<DetailPane entry={source} allEntries={[target, source]} mode="simple"
      onEdit={() => undefined} onDelete={() => undefined} onOpenRelated={() => undefined} />)

    expect(html).toContain('〈参照先〉のパスワードを使用')
    expect(html).toContain('aria-label="参照先を開く"')
    expect(html).not.toContain(targetValue)
    expect(html).not.toContain(`{REF:P@I:${target.id}}`)
  })

  it('resolves a referenced TOTP source before showing the code control', () => {
    const target = login('参照先', crypto.randomUUID())
    target.fields.find((field) => field.purpose === 'username')!.value = `otpauth://totp/Reference?secret=${crypto.randomUUID().replaceAll('-', '').toUpperCase()}`
    const source = login('参照元', crypto.randomUUID())
    source.fields.push({ id: crypto.randomUUID(), label: 'ワンタイムコード', purpose: 'otp-secret',
      value: `{REF:U@I:${target.id}}`, sensitive: true, autofill: true })

    const html = renderToStaticMarkup(<DetailPane entry={source} allEntries={[target, source]} mode="simple"
      onEdit={() => undefined} onDelete={() => undefined} onOpenRelated={() => undefined} />)

    expect(html).toContain('〈参照先〉のログインIDを使用')
    expect(html).toContain('コードを計算中…')
    expect(html).not.toContain(`{REF:U@I:${target.id}}`)
  })
})
