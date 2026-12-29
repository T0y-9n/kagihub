import { describe, expect, it } from 'vitest'
import type { VaultEntry } from './types'
import {
  buildDesktopAutoTypeSteps,
  clearPendingDesktopAutoTypeTarget,
  desktopAutoTypeRuleForEntry,
  findDesktopAutoTypeMatches,
  readPendingDesktopAutoTypeTarget,
  rememberDesktopAutoTypeTarget,
  windowTitleMatches,
} from './desktopAutoType'

function login(id: string, title: string, windowTitle?: string, sequence?: string): VaultEntry {
  return {
    id,
    parentId: null,
    kind: 'login',
    title,
    description: '',
    environment: 'local',
    ownerLabel: '',
    url: '',
    fields: [
      { id: `${id}-u`, label: 'ID', purpose: 'username', value: `${id}-user`, sensitive: false, autofill: true },
      { id: `${id}-p`, label: '鍵', purpose: 'password', value: `${id}-key`, sensitive: true, autofill: true },
    ],
    ...(windowTitle ? { autoTypeRules: [{ id: `${id}-rule`, windowTitle, sequence: sequence ?? '{USERNAME}{TAB}{PASSWORD}{ENTER}', enabled: true }] } : {}),
    tags: [],
    favorite: false,
    updatedAt: '',
    space: 'personal',
  }
}

describe('desktop Auto-Type window matching', () => {
  it('matches asterisks across a title and ignores letter case while treating other punctuation literally', () => {
    expect(windowTitleMatches('*ledger [west]*', 'Monthly LEDGER [WEST] - Entry')).toBe(true)
    expect(windowTitleMatches('*ledger [west]*', 'Monthly LEDGER W - Entry')).toBe(false)
  })

  it('returns one, multiple, and zero matching login entries without duplicating one entry', () => {
    const first = login('first', 'First', '*ledger*')
    first.autoTypeRules!.push({ id: 'first-specific', windowTitle: 'Monthly *', sequence: '{USERNAME}', enabled: true })
    const second = login('second', 'Second', '*entry*')
    const disabled = login('disabled', 'Disabled', '*ledger*')
    disabled.autoTypeRules![0]!.enabled = false
    const group: VaultEntry = { ...login('group', 'Group', '*ledger*'), kind: 'group', fields: [] }

    expect(findDesktopAutoTypeMatches([first], 'Monthly ledger').map(match => match.entry.id)).toEqual(['first'])
    expect(findDesktopAutoTypeMatches([first, second, disabled, group], 'Ledger entry').map(match => match.entry.id)).toEqual(['first', 'second'])
    expect(findDesktopAutoTypeMatches([first, second], 'Unrelated window')).toEqual([])
  })

  it('resolves the rule by space as well as item ID', () => {
    const personal = login('same', 'Personal', '*ledger*', '{USERNAME}')
    const shared = { ...login('same', 'Shared', '*ledger*', '{PASSWORD}'), space: 'shared' as const }
    const matches = findDesktopAutoTypeMatches([personal, shared], 'Ledger')

    expect(desktopAutoTypeRuleForEntry(matches, shared)?.sequence).toBe('{PASSWORD}')
  })
})

describe('desktop Auto-Type step building', () => {
  it('uses the saved sequence and resolves real fields into one native command payload', async () => {
    const entry = login('saved', 'Saved', '*target*', '{USERNAME}{TAB}{PASSWORD}{WAIT:50}{ENTER}')
    await expect(buildDesktopAutoTypeSteps(entry, entry.autoTypeRules![0])).resolves.toEqual([
      { type: 'text', value: 'saved-user' },
      { type: 'key', key: 'tab' },
      { type: 'text', value: 'saved-key' },
      { type: 'wait', milliseconds: 50 },
      { type: 'key', key: 'enter' },
    ])
  })

  it('uses username, Tab, password, and Enter when the item has no sequence', async () => {
    await expect(buildDesktopAutoTypeSteps(login('default', 'Default'))).resolves.toEqual([
      { type: 'text', value: 'default-user' },
      { type: 'key', key: 'tab' },
      { type: 'text', value: 'default-key' },
      { type: 'key', key: 'enter' },
    ])
  })

  it('generates TOTP through the real WebCrypto implementation', async () => {
    const entry = login('otp', 'OTP', '*target*', '{TOTP}{ENTER}')
    entry.fields.push({
      id: 'otp-field',
      label: 'ワンタイム',
      purpose: 'otp-secret',
      value: 'otpauth://totp/Test:item?secret=JBSWY3DPEHPK3PXP&issuer=Test',
      sensitive: true,
      autofill: true,
    })
    await expect(buildDesktopAutoTypeSteps(entry, entry.autoTypeRules![0], 0)).resolves.toEqual([
      { type: 'text', value: '282760' },
      { type: 'key', key: 'enter' },
    ])
  })

  it('uses the five-character Steam code for {TOTP}', async () => {
    const entry = login('steam', 'Steam', '*target*', '{TOTP}{ENTER}')
    entry.fields.push({
      id: 'steam-field',
      label: 'ワンタイム',
      purpose: 'otp-secret',
      value: 'otpauth://totp/Steam:test?secret=63BEDWCQZKTQWPESARIERL5DTTQFCJTK&issuer=Steam&encoder=steam',
      sensitive: true,
      autofill: true,
    })
    await expect(buildDesktopAutoTypeSteps(entry, entry.autoTypeRules![0], 1_511_200_518_000)).resolves.toEqual([
      { type: 'text', value: 'FR8RV' },
      { type: 'key', key: 'enter' },
    ])
  })
})

describe('desktop Auto-Type pending target', () => {
  it('retains only the three public window fields for two minutes', () => {
    const target = { targetHwnd: '42', title: '帳簿', executableName: 'ledger.exe' }
    rememberDesktopAutoTypeTarget(target, 1_000)
    expect(readPendingDesktopAutoTypeTarget(120_999)).toEqual(target)
    expect(readPendingDesktopAutoTypeTarget(121_000)).toBeNull()
    clearPendingDesktopAutoTypeTarget()
  })
})
