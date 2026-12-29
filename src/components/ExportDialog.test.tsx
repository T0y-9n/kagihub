import { DOMParser } from '@xmldom/xmldom'
import { renderToStaticMarkup } from 'react-dom/server'
import { describe, expect, it } from 'vitest'
import { ExportDialog, ExportQuickAction } from './ExportDialog'
import type { VaultEntry } from '../features/vault/types'

interface XmlElementLike {
  tagName: string
  textContent: string | null
  getAttribute(name: string): string | null
}

interface XmlDocumentLike {
  getElementById(id: string): XmlElementLike | null
}

function implicitRole(element: XmlElementLike): string | null {
  const explicit = element.getAttribute('role')
  if (explicit) return explicit
  if (element.tagName === 'button') return 'button'
  if (element.tagName !== 'input') return null
  const type = element.getAttribute('type') ?? 'text'
  return type === 'checkbox' ? 'checkbox' : type === 'radio' ? 'radio' : type === 'password' ? null : 'textbox'
}

function accessibleName(element: XmlElementLike, document: XmlDocumentLike): string {
  const direct = element.getAttribute('aria-label')
  if (direct) return direct
  const labelledBy = element.getAttribute('aria-labelledby')
  if (labelledBy) return labelledBy.split(/\s+/u).map((id) => document.getElementById(id)?.textContent ?? '').join(' ').trim()
  return element.textContent?.replace(/\s+/gu, ' ').trim() ?? ''
}

function getByRole(markup: string, role: string, name: string): XmlElementLike {
  const document = new DOMParser().parseFromString(`<root>${markup}</root>`, 'text/xml')
  const found = [...document.getElementsByTagName('*')].find((element) => implicitRole(element) === role && accessibleName(element, document) === name)
  if (!found) throw new Error(`role=${role} name=${name} was not found`)
  return found
}

describe('export entry and dialog semantics', () => {
  it('names the quick action entry without exposing vault values', () => {
    const lifecycle = new AbortController()
    const html = renderToStaticMarkup(<ExportQuickAction onOpen={lifecycle.abort.bind(lifecycle)} />)

    expect(getByRole(html, 'button', '書き出し')).toBeTruthy()
  })

  it('lists what the chosen format leaves out of the chosen space', () => {
    const lifecycle = new AbortController()
    const at = '2026-12-02T01:00:00.000Z'
    const item: VaultEntry = { id: 'a', parentId: null, kind: 'login', title: '入口', description: '', environment: 'cloud', ownerLabel: '', url: 'https://a.example.test/',
      urlRules: [{ id: 'a1', url: 'https://a.example.test/', mode: 'host' }, { id: 'a2', url: 'https://b.example.test/', mode: 'host' }],
      fields: [], tags: [], favorite: false, archived: true, updatedAt: at, space: 'personal' }
    const show = (defaultSpace: 'personal' | 'shared') => renderToStaticMarkup(<ExportDialog entries={[item]} defaultSpace={defaultSpace} onClose={lifecycle.abort.bind(lifecycle)} />)

    expect(show('personal')).toContain('この形式には入らない物: アーカイブの印（1件）・2つ目からの URL（1件）')
    expect(show('shared')).not.toContain('この形式には入らない物')
  })

  it('names the dialog, space choices, format choices, and final action without exposing values', () => {
    const lifecycle = new AbortController()
    const html = renderToStaticMarkup(<ExportDialog entries={[]} defaultSpace="personal" onClose={lifecycle.abort.bind(lifecycle)} />)

    expect(getByRole(html, 'dialog', '金庫を書き出す')).toBeTruthy()
    expect(getByRole(html, 'checkbox', '共有を書き出す')).toBeTruthy()
    expect(getByRole(html, 'checkbox', '個人を書き出す')).toBeTruthy()
    expect(getByRole(html, 'radio', 'CSV形式')).toBeTruthy()
    expect(getByRole(html, 'radio', 'KeePass KDBX形式')).toBeTruthy()
    expect(getByRole(html, 'button', '暗号化なしで 0 件を書き出す')).toBeTruthy()
    expect(html).toContain('暗号化されないファイル')
    expect(html).toContain('lucide-triangle-alert')
    expect(html).not.toContain('EXPORT')
    expect(html).toContain('共有の金庫')
    expect(html).toContain('個人の金庫')
    expect(html).toContain('CSV の設定')
    expect(html).toContain('添付ファイルはCSVに入りません')
    expect(html).toContain('0件')
  })
})
