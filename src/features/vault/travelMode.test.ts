import { execFileSync } from 'node:child_process'
import { mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { pathToFileURL } from 'node:url'
import { afterAll, describe, expect, it } from 'vitest'
import { findPasskeyCandidates } from '../passkeys/passkeyVault'
import { buildPasswordAudit } from '../security/passwordSecurity'
import { buildSiteBreachAudit } from '../security/siteBreaches'
import { buildExtensionCredentials } from '../../integrations/browserExtension'
import { findDesktopAutoTypeMatches } from './desktopAutoType'
import { filterEntriesBySearch } from './entrySearch'
import { travelModeAllowsDialog, travelVisibleEntries } from './travelMode'
import { buildTree, type VaultEntry, type VaultTreeNode } from './types'

const at = '2026-12-02T09:00:00.000Z'

function folder(id: string, parentId: string | null, space: VaultEntry['space'], travelSafe?: boolean): VaultEntry {
  return {
    space, id, parentId, kind: 'group', title: `フォルダ${id}`, description: '', environment: 'local', ownerLabel: '',
    url: '', fields: [], tags: [], favorite: false, updatedAt: at, ...(travelSafe ? { travelSafe } : {}),
  }
}

// Every login carries the same weak password, a site, a window rule and a passkey twin, so each consumer
// would list it when it is handed the item.
function login(id: string, parentId: string | null, space: VaultEntry['space']): VaultEntry {
  return {
    space, id, parentId, kind: 'login', title: `旅先${id}`, description: '', environment: 'local', ownerLabel: '',
    url: 'https://adobe.com/login',
    fields: [
      { id: `${id}-user`, label: 'ID', purpose: 'username', value: `user-${id}`, sensitive: false, autofill: true },
      { id: `${id}-pass`, label: 'パスワード', purpose: 'password', value: 'abc', sensitive: true, autofill: true },
    ],
    autoTypeRules: [{ id: `${id}-rule`, windowTitle: '*会計*', sequence: '{USERNAME}{TAB}{PASSWORD}', enabled: true }],
    tags: ['旅'], favorite: false, updatedAt: at,
  }
}

function passkey(id: string, parentId: string | null, space: VaultEntry['space']): VaultEntry {
  return {
    space, id, parentId, kind: 'passkey', title: `鍵${id}`, description: '', environment: 'local', ownerLabel: '', url: '',
    fields: [
      { id: `${id}-rp`, label: 'rpId', purpose: 'passkey-rp-id', value: 'adobe.com', sensitive: false, autofill: false },
      { id: `${id}-cred`, label: 'credential', purpose: 'passkey-credential-id', value: `cred-${id}`, sensitive: false, autofill: false },
    ],
    tags: [], favorite: false, updatedAt: at,
  }
}

// personal: A (marked) > A1 > a1, B > b, root r, passkey kb in B, passkey ka in A
// shared:   P > S (marked) > s, P > p
const vault: VaultEntry[] = [
  folder('A', null, 'personal', true), folder('A1', 'A', 'personal'), login('a1', 'A1', 'personal'), passkey('ka', 'A', 'personal'),
  folder('B', null, 'personal'), login('b', 'B', 'personal'), passkey('kb', 'B', 'personal'),
  login('r', null, 'personal'),
  folder('P', null, 'shared'), folder('S', 'P', 'shared', true), login('s', 'S', 'shared'), login('p', 'P', 'shared'),
]
const hidden = ['B', 'b', 'kb', 'r', 'p']
const kept = ['A', 'A1', 'a1', 'ka', 'P', 'S', 's']

const ids = (list: readonly { id: string }[]) => list.map(item => item.id).sort()
const treeIds = (nodes: VaultTreeNode[]): string[] => nodes.flatMap(node => [node.id, ...treeIds(node.children)])

describe('travel mode visible entries', () => {
  it('keeps every item when travel mode is off', () => {
    expect(travelVisibleEntries(vault, false)).toBe(vault)
  })

  it('keeps marked folders, everything under them, and only the folders above them', () => {
    expect(ids(travelVisibleEntries(vault, true))).toEqual([...kept].sort())
  })

  it('does not let an item claim the mark for itself outside a folder', () => {
    const marked = { ...login('x', null, 'personal'), travelSafe: true }
    expect(ids(travelVisibleEntries([...vault, marked], true))).not.toContain('x')
  })
})

describe('travel mode leaves hidden items out of every consumer', () => {
  const shown = travelVisibleEntries(vault, true)
  const consumers: [string, (entries: VaultEntry[]) => string[]][] = [
    ['tree', entries => treeIds(buildTree(entries))],
    ['search', entries => ids(filterEntriesBySearch(entries, '旅先', entries))],
    ['quick access', entries => ids(filterEntriesBySearch(entries.filter(entry => entry.kind !== 'group'), '旅先', entries, 'quick'))],
    ['desktop Auto-Type', entries => findDesktopAutoTypeMatches(entries, '月次会計').map(match => match.entry.id)],
    ['browser extension', entries => buildExtensionCredentials(entries).map(item => item.id)],
    ['passkey candidates', entries => ids(findPasskeyCandidates(entries, { rpId: 'adobe.com', allowCredentials: [] }))],
    ['password audit', entries => ids(buildPasswordAudit(entries))],
    ['site breach audit', entries => ids(buildSiteBreachAudit(entries, [{ name: 'Adobe', title: 'Adobe', domain: 'adobe.com', breachDate: '2026-12-03', addedDate: '2026-12-04T00:00:00Z', passwords: true }]))],
  ]
  for (const [name, consumer] of consumers) {
    it(`${name}: lists a hidden item from the full vault but not from the travel list`, () => {
      const fromFull = consumer(vault)
      expect(hidden.some(id => fromFull.includes(id))).toBe(true)
      const fromShown = consumer(shown)
      for (const id of hidden) expect(fromShown).not.toContain(id)
    })
  }
})

describe('App hands the travel list to every consumer', () => {
  const app = readFileSync(join(process.cwd(), 'src/App.tsx'), 'utf8')
  // `viewEntries` is the travel list with fill-only secrets emptied for members who cannot write (fillOnly.ts).
  it.each([
    ['the screen list, built from the travel list', /const viewEntries = useMemo\(\(\) => fillOnlyViewEntries\(shownEntries,/],
    ['the Auto-Type list, built from the screen list', /const autoTypeEntries = useMemo\(\(\) => entriesForDesktopAutoType\(viewEntries,/],
    ['the reference resolution used by the audit', /resolveUsableEntryReferences\(viewEntries,/],
    ['the space list behind tree, list and search', /const spaceEntries = useMemo\(\(\) => viewEntries\.filter/],
    ['the quick access window and Auto-Type', /<QuickAccessHost locked=\{false\} entries=\{viewEntries\} autoTypeEntries=\{autoTypeEntries\}/],
    ['the SSH agent', /configureSshAgent\(sshAgentEnabled, appState === 'unlocked', shownEntries\)/],
    ['the app handoff pump', /entries: \(\) => entriesForAppHandoff\(shownEntriesRef\.current,/],
  ])('%s', (_name, pattern) => {
    expect(app).toMatch(pattern)
  })

  it('never hands the full list to the browser extension or passkey lookups', () => {
    expect(app).not.toMatch(/syncBrowserExtension\(entries,/)
    expect(app).not.toMatch(/findPasskeyCandidates\((entries|entriesRef\.current),/)
    expect(app).not.toMatch(/<QuickAccessHost locked=\{false\} entries=\{entries\}/)
    expect(app).not.toMatch(/const spaceEntries = useMemo\(\(\) => entries\.filter/)
    expect(app).not.toMatch(/const viewEntries = useMemo\(\(\) => fillOnlyViewEntries\(entries,/)
  })

  it('keeps the password capture review, which rewrites the whole vault, closed during travel mode', () => {
    expect(app).toMatch(/captureExtensionId && session && !travelMode && <PasswordCaptureInbox/)
  })

  it('hides a related item that sits in an unmarked folder', () => {
    expect(app).toMatch(/relatedItemOpenView\(viewEntries, space, id\)/)
  })
})

describe('whole-vault tools stay closed during travel mode', () => {
  it.each(['export', 'import', 'keepass-import', 'organize', 'categories', 'space-migration', 'tag-manager', 'use-only-share', 'app-deliveries'])('%s', dialog => {
    expect(travelModeAllowsDialog(dialog, true)).toBe(false)
    expect(travelModeAllowsDialog(dialog, false)).toBe(true)
  })

  it('keeps the settings and the travel mode dialog itself open', () => {
    expect(travelModeAllowsDialog('security', true)).toBe(true)
    expect(travelModeAllowsDialog('travel-mode', true)).toBe(true)
  })
})

const work = mkdtempSync(join(tmpdir(), 'key-vault-travel-'))
afterAll(() => rmSync(work, { recursive: true, force: true }))

function runWithRealLocalStorage(file: string, source: string): string {
  const moduleUrl = pathToFileURL(join(process.cwd(), 'src/features/vault/travelMode.ts')).href
  return execFileSync(process.execPath, [
    '--experimental-webstorage', `--localstorage-file=${join(work, file)}`,
    '--import', 'tsx', '--input-type=module', '--eval',
    `import * as travel from ${JSON.stringify(moduleUrl)}; ${source}`,
  ], { encoding: 'utf8' }).trim()
}

describe('travel mode is kept on this device only', () => {
  it('reads off before anything is saved and keeps on across a restart', () => {
    expect(runWithRealLocalStorage('a.json', 'process.stdout.write(String(travel.readTravelMode()))')).toBe('false')
    runWithRealLocalStorage('a.json', 'travel.saveTravelMode(true)')
    expect(runWithRealLocalStorage('a.json', 'process.stdout.write(String(travel.readTravelMode()))')).toBe('true')
    runWithRealLocalStorage('a.json', 'travel.saveTravelMode(false)')
    expect(runWithRealLocalStorage('a.json', 'process.stdout.write(String(travel.readTravelMode()))')).toBe('false')
  })

  it('treats a value it did not write as off', () => {
    expect(runWithRealLocalStorage('b.json', `localStorage.setItem(travel.TRAVEL_MODE_STORAGE_KEY, 'yes'); process.stdout.write(String(travel.readTravelMode()))`)).toBe('false')
  })
})
