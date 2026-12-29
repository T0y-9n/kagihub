import { describe, expect, it } from 'vitest'
import { draftToEntry } from './entryDraft'
import { itemFieldValue, itemSearchText, itemSummary } from './itemKinds'
import {
  envNameProblem, envRegistration, ENV_TARGET_WINDOWS_USER, planEnvRegister, registeredHere, withEnvRegistration, withoutEnvRegistration,
} from './osEnvironment'
import type { EntryDraft, VaultEntry } from './types'

const VALUE = 'sk-' + crypto.randomUUID()

function envItem(title: string, name: string, value = VALUE): VaultEntry {
  return draftToEntry({ kind: 'env', title, url: '', username: '', password: '', parentId: null, description: '',
    environment: 'local', ownerLabel: '', tags: '', favorite: false, space: 'personal',
    itemValues: { 'env-name': name, 'env-value': value } } satisfies EntryDraft)
}

const registered = (entry: VaultEntry, computer = 'PC-A', name = itemFieldValue(entry, 'env-name')) =>
  withEnvRegistration(entry, { name, target: ENV_TARGET_WINDOWS_USER, at: '2026-12-01T07:30:00.000Z', computer })

describe('environment-variable names', () => {
  it('accepts portable names', () => {
    for (const name of ['OPENAI_API_KEY', '_private', 'a1']) expect(envNameProblem(name)).toBeNull()
  })
  it('refuses empty, malformed and too long names', () => {
    for (const name of ['', ' ', '1ABC', 'A-B', 'A B', 'A=B', '名前', 'A'.repeat(256)]) expect(envNameProblem(name)).not.toBeNull()
  })
  it('refuses system and KagiHub startup settings regardless of case', () => {
    for (const name of ['Path', 'PATH', 'temp', 'UserProfile', 'OneDrive', 'Node_Options', 'node_path',
      'keyvault_broker_script', 'Key_Vault_Node_Executable', 'WebView2_Example']) {
      expect(envNameProblem(name)).toMatch(/Windows/)
    }
  })
})

describe('the environment-variable item', () => {
  it('keeps its name, a hidden value and the Windows per-user target in fields', () => {
    const entry = envItem('OpenAI', 'OPENAI_API_KEY')
    expect(entry.kind).toBe('env')
    expect(itemFieldValue(entry, 'env-name')).toBe('OPENAI_API_KEY')
    expect(entry.fields.find(field => field.purpose === 'env-value')).toMatchObject({ value: VALUE, sensitive: true, autofill: false })
    expect(itemFieldValue(entry, 'env-target')).toBe(ENV_TARGET_WINDOWS_USER)
  })

  it('records a registration in one field and removes it again', () => {
    const entry = registered(envItem('OpenAI', 'OPENAI_API_KEY'))
    expect(envRegistration(entry)).toEqual({ name: 'OPENAI_API_KEY', target: 'windows-user', at: '2026-12-01T07:30:00.000Z', computer: 'PC-A' })
    expect(entry.fields.filter(field => field.purpose === 'env-registration')).toHaveLength(1)
    expect(entry.fields.find(field => field.purpose === 'env-registration')).toMatchObject({ sensitive: false, autofill: false })
    const again = registered(entry, 'PC-A')
    expect(again.fields.find(field => field.purpose === 'env-registration')!.id).toBe(entry.fields.find(field => field.purpose === 'env-registration')!.id)
    expect(envRegistration(withoutEnvRegistration(entry))).toBeNull()
  })

  it('keeps the registration when the item is edited', () => {
    const entry = registered(envItem('OpenAI', 'OPENAI_API_KEY'))
    const edited = draftToEntry({ id: entry.id, kind: 'env', title: 'OpenAI 本番', url: '', username: '', password: '', parentId: null,
      description: 'メモ', environment: 'local', ownerLabel: '', tags: '', favorite: false, space: 'personal',
      itemValues: { 'env-name': 'OPENAI_API_KEY', 'env-value': 'new-value' } }, entry)
    expect(envRegistration(edited)?.computer).toBe('PC-A')
    expect(itemFieldValue(edited, 'env-value')).toBe('new-value')
  })

  it('summarises with the name only (the list marks registration with its own chip), never the value', () => {
    const entry = envItem('OpenAI', 'OPENAI_API_KEY')
    expect(itemSummary(entry)).toBe('OPENAI_API_KEY')
    expect(itemSummary(registered(entry))).toBe('OPENAI_API_KEY')
    expect(itemSearchText(registered(entry))).not.toContain(VALUE)
  })
})

describe('planning a registration', () => {
  const own = envItem('OpenAI', 'OPENAI_API_KEY')

  it('writes without asking when the OS does not have the name yet', () => {
    expect(planEnvRegister([own], own, false, 'PC-A')).toEqual({ step: 'write', overwrite: false })
  })

  it('overwrites its own registration on this PC without asking', () => {
    const entry = registered(own)
    expect(planEnvRegister([entry], entry, true, 'PC-A')).toEqual({ step: 'write', overwrite: true })
  })

  it('asks first when the name is already set outside KagiHub, and never shows the old value', () => {
    const plan = planEnvRegister([own], own, true, 'PC-A')
    expect(plan.step).toBe('confirm')
    if (plan.step !== 'confirm') return
    expect(plan.message).toContain('OPENAI_API_KEY')
    expect(plan.message).toContain('元の値は表示しません')
  })

  it('asks first when another item registered the same name on this PC, naming that item', () => {
    const other = registered(envItem('古い鍵', 'OPENAI_API_KEY', 'old'))
    const plan = planEnvRegister([other, own], own, true, 'PC-A')
    expect(plan.step).toBe('confirm')
    if (plan.step === 'confirm') expect(plan.message).toContain('古い鍵')
  })

  it('treats a registration made on another PC as outside KagiHub here', () => {
    const elsewhere = registered(own, 'PC-B')
    expect(planEnvRegister([elsewhere], elsewhere, true, 'PC-A').step).toBe('confirm')
  })

  it('refuses an empty value, a bad name, or a renamed item still registered under the old name', () => {
    expect(planEnvRegister([], envItem('x', 'GOOD', ''), false, 'PC-A').step).toBe('refuse')
    expect(planEnvRegister([], envItem('x', 'Path'), false, 'PC-A').step).toBe('refuse')
    const renamed = registered(envItem('x', 'NEW_NAME'), 'PC-A', 'OLD_NAME')
    const plan = planEnvRegister([renamed], renamed, false, 'PC-A')
    expect(plan.step).toBe('refuse')
    if (plan.step === 'refuse') expect(plan.reason).toContain('OLD_NAME')
  })
})

describe('items registered on this PC', () => {
  it('lists only environment-variable items registered here', () => {
    const here = registered(envItem('a', 'A_KEY'), 'PC-A')
    const there = registered(envItem('b', 'B_KEY'), 'PC-B')
    const none = envItem('c', 'C_KEY')
    expect(registeredHere([here, there, none], 'PC-A').map(entry => entry.title)).toEqual(['a'])
  })
})
