import { renderToStaticMarkup } from 'react-dom/server'
import { expect, it } from 'vitest'
import { brokerBlockedMessage } from './BrokerPortBanner'
import { CodeWorksSettingsDialog } from './CodeWorksSettingsDialog'
import { EntryDialog } from './EntryDialog'
import { SecuritySettingsDialog } from './SecuritySettingsDialog'

// Someone who installed Key-Vault by itself has never heard of the publisher's other services.
const inHouse = /Code:Rei|CodeWorks|XServer|Mail-Thunder/i
const nothing = () => undefined

it('names no in-house service in the entry form of a vault that uses none', () => {
  const html = renderToStaticMarkup(<EntryDialog parentId={null} allEntries={[]} currentSpace="personal" mode="simple"
    onClose={nothing} onSave={async () => undefined} />)
  expect(html).toContain('add-field-category')
  expect(html).not.toMatch(inHouse)
})

it('shows the signing settings and history only on a device that signs', () => {
  const settings = (signing: boolean) => renderToStaticMarkup(<SecuritySettingsDialog entries={[]} value={5} desktopControls
    signingTime={signing ? { hours: 8, change: nothing } : undefined}
    onChange={nothing} onOpenEntry={nothing} onClose={nothing} />)
  expect(settings(true)).toContain('署名を続ける時間')
  expect(settings(true)).toContain('署名記録')
  expect(settings(true)).not.toMatch(inHouse)
  expect(settings(false)).not.toMatch(inHouse)
})

it('sets up the connection to any team server without naming the one the publisher runs', () => {
  const html = renderToStaticMarkup(<CodeWorksSettingsDialog onClose={nothing} />)
  const visible = html.replace(/<[^>]*>/gu, ' ')
  expect(visible).toContain('URL')
  expect(visible).not.toMatch(inHouse)
})

it('says which app holds the connection port without naming the apps that wait for it', () => {
  const message = brokerBlockedMessage({ port: 7341, running: false, owned: false, failure: null, blocker: { pid: 1234, exe: 'other.exe' } })
  expect(message).toContain('other.exe')
  expect(message).not.toMatch(inHouse)
})
