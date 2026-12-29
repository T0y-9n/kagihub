import { renderToStaticMarkup } from 'react-dom/server'
import { describe, expect, it } from 'vitest'
import { EntryDialog } from './EntryDialog'
import { SpaceProfileSettings } from './SpaceProfileSettings'
import { draftToEntry } from '../features/vault/entryDraft'
import { SPACE_DESCRIPTION_MAX_CHARS } from '../features/vault/spaceProfile'
import type { VaultEntry } from '../features/vault/types'

const profiles = {
  shared: { defaultUserName: 'office-staff', description: '事業所の共有' },
  personal: { defaultUserName: 'me@example.test', description: '' },
}

function existing(): VaultEntry {
  return {
    id: crypto.randomUUID(), parentId: null, kind: 'login', title: 'Portal', description: '', environment: 'cloud', ownerLabel: '',
    url: 'https://portal.example/login',
    fields: [{ id: 'username', label: 'ID', purpose: 'username', value: 'stored-user', sensitive: false, autofill: true }],
    tags: [], favorite: false, updatedAt: '', space: 'shared',
  }
}

describe('default user name in the entry dialog', () => {
  it('puts the current space default user name into a new login', () => {
    const html = renderToStaticMarkup(<EntryDialog parentId={null} allEntries={[]} currentSpace="shared" mode="simple"
      defaultUserNames={{ shared: profiles.shared.defaultUserName, personal: profiles.personal.defaultUserName }}
      onSave={draftToEntry} onClose={crypto.randomUUID} />)
    expect(html).toContain('value="office-staff"')
  })

  it('leaves an existing item user name as it is', () => {
    const entry = existing()
    const html = renderToStaticMarkup(<EntryDialog entry={entry} parentId={null} allEntries={[entry]} currentSpace="shared" mode="simple"
      defaultUserNames={{ shared: 'office-staff' }} onSave={draftToEntry} onClose={crypto.randomUUID} />)
    expect(html).toContain('value="stored-user"')
    expect(html).not.toContain('office-staff')
  })
})

describe('space profile settings', () => {
  it('shows both spaces with the description limit', () => {
    const html = renderToStaticMarkup(<SpaceProfileSettings profiles={profiles} canWriteShared onSave={async () => undefined} />)
    expect(html).toContain('既定のユーザー名')
    expect(html).toContain('事業所の共有')
    expect(html).toContain('me@example.test')
    expect(html).toContain(`maxLength="${SPACE_DESCRIPTION_MAX_CHARS}"`)
  })

  it('locks the shared space for a member who cannot write it', () => {
    const html = renderToStaticMarkup(<SpaceProfileSettings profiles={profiles} canWriteShared={false} onSave={async () => undefined} />)
    expect(html).toMatch(/<fieldset[^>]*aria-label="共有の金庫の設定"[^>]*disabled=""/)
    expect(html).not.toMatch(/<fieldset[^>]*aria-label="個人の金庫の設定"[^>]*disabled=""/)
    expect(html).toContain('共有の設定は管理者だけが変えられます')
  })
})
