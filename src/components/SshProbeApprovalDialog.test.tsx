import { renderToStaticMarkup } from 'react-dom/server'
import { expect, it } from 'vitest'
import { registeredEnvProbeValue, registeredHttpsProbeEntry, registeredHttpsProbeToken, registeredSshProbeEntry, registeredSshProbePassphrase, type EnvProbeApproval, type SshProbeApproval } from '../integrations/desktopSshProbe'
import type { VaultEntry } from '../features/vault/types'
import { SshProbeApprovalDialog } from './SshProbeApprovalDialog'

const approval: SshProbeApproval = {
  host: 'vault.example.test', user: 'deploy', port: 22,
  keyFingerprint: 'SHA256:fixture', hostKeyFingerprint: 'SHA256:host-fixture', entryId: 'registered-entry',
  profileVersion: 'internal-profile-version',
  requests: [{ requestHandle: 'internal-request-handle', expiresAt: Date.now() + 10000, requester: 'key-vault-cli' }],
}

it('shows the fixed SSH connection and disables approval without the registered item', () => {
  const html = renderToStaticMarkup(<SshProbeApprovalDialog
    approval={approval} entryTitle={undefined} busy={false} onDecision={() => undefined} />)
  expect(html).toContain('deploy@vault.example.test:22')
  expect(html).toContain('SHA256:fixture')
  expect(html).toContain('SHA256:host-fixture')
  expect(html).toContain('KagiHub CLI')
  expect(html).toMatch(/<button[^>]*disabled=""[^>]*>接続試験を許可/u)
  expect(html).not.toContain(approval.entryId)
  expect(html).not.toContain(approval.profileVersion)
  expect(html).not.toContain(approval.requests[0]!.requestHandle)
})

it('uses only the unique allowed personal item and requires an unambiguous passphrase field', () => {
  const field = { id: 'fixture', label: 'Password', purpose: 'password' as const, value: 'fixture-value', sensitive: true, autofill: false }
  const entry: VaultEntry = {
    id: approval.entryId, kind: 'login', title: '接続試験', space: 'personal', parentId: null,
    url: '', description: '', environment: 'other', ownerLabel: '', fields: [field],
    tags: [], favorite: false, updatedAt: '',
  }
  expect(registeredSshProbeEntry([entry], approval.entryId)).toBe(entry)
  expect(registeredSshProbeEntry([{ ...entry, space: 'shared' }], approval.entryId)).toBeUndefined()
  expect(registeredSshProbeEntry([{ ...entry, archived: true }], approval.entryId)).toBeUndefined()
  expect(registeredSshProbeEntry([{ ...entry, fillOnly: true }], approval.entryId)).toBeUndefined()
  expect(registeredSshProbeEntry([entry, entry], approval.entryId)).toBeUndefined()
  expect(registeredSshProbePassphrase(entry)).toBe(field.value)
  expect(registeredSshProbePassphrase({ ...entry, fields: [field, field] })).toBeUndefined()
})

it('shows the fixed HTTPS GET and uses only a dedicated personal token', () => {
  const field = { id: 'fixture', label: 'Token', purpose: 'env-value' as const, value: 'fixture-token', sensitive: true, autofill: false }
  const entry: VaultEntry = {
    id: approval.entryId, kind: 'env', title: '固定の接続試験', space: 'personal', parentId: null,
    url: '', description: '', environment: 'other', ownerLabel: '', fields: [field],
    tags: [], favorite: false, updatedAt: '',
  }
  expect(registeredHttpsProbeEntry([entry], approval.entryId)).toBe(entry)
  expect(registeredHttpsProbeEntry([{ ...entry, kind: 'login' }], approval.entryId)).toBeUndefined()
  expect(registeredHttpsProbeEntry([{ ...entry, space: 'shared' }], approval.entryId)).toBeUndefined()
  expect(registeredHttpsProbeToken(entry)).toBe(field.value)
  expect(registeredHttpsProbeToken({ ...entry, fields: [field, field] })).toBeUndefined()
  const url = 'https://service.example.test/health'
  const html = renderToStaticMarkup(<SshProbeApprovalDialog
    approval={{ url, entryId: approval.entryId, profileVersion: approval.profileVersion, requests: approval.requests }}
    entryTitle={entry.title} busy={false} onDecision={() => undefined} />)
  expect(html).toContain(url)
  expect(html).toContain('GET')
  expect(html).not.toContain(field.value)
  expect(html).not.toContain(approval.profileVersion)
  expect(html).not.toContain('SHA256')
})

it('shows the fixed command registration and uses the unique matching environment value', () => {
  const envApproval: EnvProbeApproval = {
    program: 'C:/Program Files/Fixture/check.exe',
    args: ['--check', 'two words', ''],
    purpose: '登録済みの動作確認',
    environmentName: 'FIXTURE_TOKEN',
    programSha256: 'a'.repeat(64),
    entryId: approval.entryId,
    profileVersion: approval.profileVersion,
    requests: approval.requests,
  }
  const name = { id: 'name', label: '名前', purpose: 'env-name' as const, value: 'FIXTURE_TOKEN', sensitive: false, autofill: false }
  const value = { id: 'value', label: '値', purpose: 'env-value' as const, value: 'fixture-secret', sensitive: true, autofill: false }
  const entry: VaultEntry = {
    id: approval.entryId, kind: 'env', title: '固定コマンド', space: 'personal', parentId: null,
    url: '', description: '', environment: 'other', ownerLabel: '', fields: [name, value],
    tags: [], favorite: false, updatedAt: '',
  }
  expect(registeredEnvProbeValue(entry, envApproval.environmentName)).toBe(value.value)
  expect(registeredEnvProbeValue(entry, 'DIFFERENT_TOKEN')).toBeUndefined()
  expect(registeredEnvProbeValue({ ...entry, fields: [name, name, value] }, name.value)).toBeUndefined()
  expect(registeredEnvProbeValue({ ...entry, fields: [name, { ...value, sensitive: false }] }, name.value)).toBeUndefined()
  const html = renderToStaticMarkup(<SshProbeApprovalDialog
    approval={envApproval} entryTitle={entry.title} busy={false} onDecision={() => undefined} />)
  for (const shown of [envApproval.program, '--check', 'two words', envApproval.purpose, name.value, envApproval.programSha256]) {
    expect(html).toContain(shown)
  }
  expect(html).not.toContain(value.value)
  expect(html).not.toContain(envApproval.profileVersion)
})
