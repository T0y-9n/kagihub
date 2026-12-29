import { renderToStaticMarkup } from 'react-dom/server'
import { describe, expect, it } from 'vitest'
import { SyncSettingsDialog } from './SyncSettingsDialog'

// The dialog proposes the address it is served from; Node has no page address.
Object.assign(globalThis, { location: new URL('http://localhost:5173') })
const never = async () => { throw new Error('not used') }
const render = (props: { serverRolledBack?: boolean; onAcceptRestored?: () => void }) => renderToStaticMarkup(
  <SyncSettingsDialog onCreateSetup={never} onConfirmOwnerSigner={never} onConnect={never} onClose={() => undefined} {...props} />)

describe('SyncSettingsDialog after the server went back', () => {
  it('offers the owner to accept the server only while synchronization is stopped for that reason', () => {
    expect(render({ serverRolledBack: true, onAcceptRestored: () => undefined })).toContain('控えから戻したサーバーを受け入れる')
    expect(render({ onAcceptRestored: () => undefined })).not.toContain('控えから戻したサーバーを受け入れる')
  })

  it('sends everyone else to the owner', () => {
    const html = render({ serverRolledBack: true })
    expect(html).not.toContain('控えから戻したサーバーを受け入れる')
    expect(html).toContain('管理者に知らせてください')
  })
})
