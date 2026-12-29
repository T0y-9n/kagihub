import { describe, expect, it } from 'vitest'
import { buildExtensionCredentials } from '../../integrations/browserExtension'
import { siteLoginCandidates } from '../../integrations/desktopAppHandoff'
import { buildPasswordAudit, findEntrySecurityIssues } from '../security/passwordSecurity'
import type { VaultEntry } from './types'

const at = '2026-12-02T03:00:00.000Z'

describe('resolved field references at secret-use boundaries', () => {
  it('sends resolved values to the extension and desktop handoff, while keeping the stored entry unchanged', () => {
    const targetId = crypto.randomUUID()
    const secret = `delivery-${crypto.randomUUID()}`
    const target: VaultEntry = {
      id: targetId, parentId: null, kind: 'login', title: '参照先', description: '', environment: 'cloud', ownerLabel: '',
      url: 'https://delivery.example.test/login', fields: [
        { id: crypto.randomUUID(), label: 'ログインID', purpose: 'username', value: 'delivery-user', sensitive: false, autofill: true },
        { id: crypto.randomUUID(), label: 'パスワード', purpose: 'password', value: secret, sensitive: true, autofill: true },
      ], tags: [], favorite: false, createdAt: at, updatedAt: at, space: 'personal',
    }
    const source: VaultEntry = {
      id: crypto.randomUUID(), parentId: null, kind: 'login', title: '参照元', description: '', environment: 'cloud', ownerLabel: '',
      url: 'https://delivery.example.test/login', fields: [
        { id: crypto.randomUUID(), label: 'ログインID', purpose: 'username', value: `{REF:U@I:${targetId}}`, sensitive: false, autofill: true },
        { id: crypto.randomUUID(), label: 'パスワード', purpose: 'password', value: `{REF:P@I:${targetId}}`, sensitive: true, autofill: true },
      ], tags: [], favorite: false, createdAt: at, updatedAt: at, space: 'personal',
    }

    const extension = buildExtensionCredentials([target, source]).find((entry) => entry.id === source.id)!
    expect(extension).toMatchObject({ username: 'delivery-user', password: secret })
    expect(JSON.stringify(extension)).not.toContain('{REF:')

    const handoff = siteLoginCandidates([target, source], {
      handoffId: crypto.randomUUID(), appId: 'browser', displayName: 'Browser', requestId: crypto.randomUUID(), purpose: 'site_login',
      expiresAt: Date.now() + 60_000, match: { hosts: ['delivery.example.test'] },
    })
    expect(handoff.find((row) => row.credential.id === source.id)?.credential).toMatchObject({ username: 'delivery-user', password: secret })
    expect(source.fields.some((field) => field.value.startsWith('{REF:'))).toBe(true)
  })

  it('checks weakness and reuse against resolved values', () => {
    const targetId = crypto.randomUUID()
    const secret = `Strong-${crypto.randomUUID()}!`
    const target: VaultEntry = {
      id: targetId, parentId: null, kind: 'login', title: '原本', description: '', environment: 'other', ownerLabel: '', url: 'https://audit.example.test/',
      fields: [{ id: crypto.randomUUID(), label: 'パスワード', purpose: 'password', value: secret, sensitive: true, autofill: true }],
      tags: [], favorite: false, createdAt: at, updatedAt: at, space: 'personal',
    }
    const source: VaultEntry = {
      id: crypto.randomUUID(), parentId: null, kind: 'login', title: '参照', description: '', environment: 'other', ownerLabel: '', url: 'https://other.example.test/',
      fields: [{ id: crypto.randomUUID(), label: 'パスワード', purpose: 'password', value: `{REF:P@I:${targetId}}`, sensitive: true, autofill: true }],
      tags: [], favorite: false, createdAt: at, updatedAt: at, space: 'personal',
    }

    const rows = buildPasswordAudit([target, source])
    expect(rows.map((row) => [row.id, row.reuseCount])).toEqual(expect.arrayContaining([[target.id, 1], [source.id, 1]]))
    expect(findEntrySecurityIssues(source, [target, source]).some((finding) => finding.code === 'reused-password')).toBe(true)
    expect(findEntrySecurityIssues(source, [target, source]).some((finding) => finding.code === 'weak-password')).toBe(false)
  })

  it('does not inspect a referenced password that the current member cannot reveal', () => {
    const targetId = crypto.randomUUID()
    const target: VaultEntry = {
      id: targetId, parentId: null, kind: 'login', title: '利用専用', description: '', environment: 'other', ownerLabel: '', url: '',
      fields: [{ id: crypto.randomUUID(), label: 'パスワード', purpose: 'password', value: 'short', sensitive: true, autofill: true }],
      tags: [], favorite: false, createdAt: at, updatedAt: at, space: 'shared',
    }
    const source: VaultEntry = {
      id: crypto.randomUUID(), parentId: null, kind: 'login', title: '参照元', description: '', environment: 'other', ownerLabel: '', url: '',
      fields: [{ id: crypto.randomUUID(), label: 'パスワード', purpose: 'password', value: `{REF:P@I:${targetId}}`, sensitive: true, autofill: true }],
      tags: [], favorite: false, createdAt: at, updatedAt: at, space: 'shared',
    }

    expect(findEntrySecurityIssues(source, [target, source], new Date(at), { canUse: (entry) => entry.id !== targetId })).toEqual([])
  })
})
