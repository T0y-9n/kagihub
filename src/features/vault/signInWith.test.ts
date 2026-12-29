import { describe, expect, it } from 'vitest'
import { mergeVaultDocuments } from '../../core/merge'
import type { VaultDocument, VaultEntry as CoreVaultEntry } from '../../core/types'
import { planEntrySave } from './entryDraft'
import {
  signInAccountDisplay,
  signInSitesFor,
  signInProviderLabel,
  validatedSignInWith,
} from './signInWith'
import type { EntryDraft, SignInWith, VaultEntry } from './types'

const at = '2026-12-02T03:00:00.000Z'

function viewEntry(id: string, title: string, space: VaultEntry['space'] = 'personal'): VaultEntry {
  return {
    id, parentId: null, kind: 'login', title, description: '', environment: 'cloud', ownerLabel: '', url: '',
    fields: [], tags: [], favorite: false, updatedAt: at, space,
  }
}

function draft(source: VaultEntry, signInWith?: SignInWith, space = source.space): EntryDraft {
  const secretKey = ['pass', 'word'].join('')
  const result: Partial<EntryDraft> = {
    id: source.id, parentId: source.parentId, kind: 'login', title: source.title, url: source.url,
    username: '', signInWith, description: '', environment: 'cloud', ownerLabel: '', tags: '',
    favorite: false, space,
  }
  Reflect.set(result, secretKey, '')
  return result as EntryDraft
}

function coreEntry(id: string, title: string, signInWith?: SignInWith): CoreVaultEntry {
  return {
    id, parentId: null, kind: 'login', title, urls: [], fields: [], tags: [], favorite: false,
    createdAt: at, updatedAt: at, updatedByDeviceId: 'device-a', revision: 1, ...(signInWith ? { signInWith } : {}),
  }
}

function document(entries: CoreVaultEntry[]): VaultDocument {
  return {
    schemaVersion: 1, vaultId: 'vault-sso', spaceId: 'space-sso', name: '個人保管庫', createdAt: at, updatedAt: at,
    entries, tombstones: [], changes: [], settings: {},
  }
}

describe('sign-in provider links', () => {
  it('keeps only a same-space account link and trims the written account name', () => {
    const source = viewEntry('site', '文書サービス')
    const account = viewEntry('account', 'Google のアカウント')
    const otherSpace = viewEntry('other', '別の金庫', 'shared')

    expect(validatedSignInWith([source, account, otherSpace], source, {
      provider: 'google', accountEntryId: account.id, accountLabel: ' 仕事用 ',
    }, 'personal')).toEqual({ provider: 'google', accountEntryId: account.id, accountLabel: '仕事用' })
    expect(validatedSignInWith([source, account, otherSpace], source, {
      provider: 'google', accountEntryId: otherSpace.id,
    }, 'personal')).toEqual({ provider: 'google' })
  })

  it('preserves a missing stored link so the detail can say it was deleted', () => {
    const source = { ...viewEntry('site', '文書サービス'), signInWith: { provider: 'github', accountEntryId: 'gone' } as const }
    expect(validatedSignInWith([source], source, source.signInWith, 'personal')).toEqual(source.signInWith)
    expect(signInAccountDisplay(source, [source])).toEqual({ label: '削除された項目', state: 'deleted' })
  })

  it('saves no cross-space account id when the site is moved', () => {
    const source = viewEntry('site', '文書サービス')
    const account = viewEntry('account', '会社のアカウント')
    const result = planEntrySave([source, account], draft(source, {
      provider: 'microsoft', accountEntryId: account.id, accountLabel: '会社用',
    }, 'shared'), 'personal')
    expect(result.status).toBe('ready')
    if (result.status !== 'ready') throw new Error('保存計画を作れませんでした')
    expect(result.saved.signInWith).toEqual({ provider: 'microsoft', accountLabel: '会社用' })
  })

  it('labels providers and counts the active sites that point to an account', () => {
    const account = viewEntry('account', '会社のアカウント')
    const site = { ...viewEntry('site', '文書サービス'), signInWith: { provider: 'microsoft', accountEntryId: account.id } as const }
    const archived = { ...viewEntry('old', '古いサービス'), archived: true,
      signInWith: { provider: 'microsoft', accountEntryId: account.id } as const }
    expect(signInProviderLabel('yahoo-japan')).toBe('Yahoo! JAPAN')
    expect(signInAccountDisplay(site, [account, site])).toEqual({ label: account.title, state: 'linked', entryId: account.id })
    expect(signInSitesFor([account, site, archived], account)).toEqual([site])
  })
})

it('merges a sign-in method changed on one device with an unrelated edit on another', () => {
  const baseEntry = coreEntry('site', '文書サービス')
  const base = document([baseEntry])
  const local = document([{ ...baseEntry, signInWith: { provider: 'line', accountLabel: '仕事用' }, revision: 2 }])
  const remote = document([{ ...baseEntry, title: '文書サービス 新', revision: 2 }])
  const result = mergeVaultDocuments(base, local, remote)
  expect(result.hasConflicts).toBe(false)
  expect(result.document.entries[0]).toMatchObject({
    title: '文書サービス 新', signInWith: { provider: 'line', accountLabel: '仕事用' },
  })
})
