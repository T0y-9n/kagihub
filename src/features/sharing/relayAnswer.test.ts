import { createServer } from 'node:http'
import { expect, it } from 'vitest'
import { phoneCardReader } from '../security/phoneCardReader'
import { MY_NUMBER_CARD_CHALLENGE_PREFIX } from '../security/myNumberCardUnlock'
import { draftToEntry } from '../vault/entryDraft'
import { createShareLink } from './shareLink'

/** A loopback HTTP server that is not a KagiHub relay: it answers 201 with whatever it was told to. */
async function withServer(answer: unknown, run: (origin: string) => Promise<void>) {
  const server = createServer((request, response) => {
    request.resume()
    request.on('end', () => { response.writeHead(201, { 'content-type': 'application/json' }); response.end(JSON.stringify(answer)) })
  })
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
  const address = server.address()
  if (!address || typeof address === 'string') throw new Error('no port')
  try { await run(`http://127.0.0.1:${address.port}`) } finally { server.closeAllConnections(); await new Promise<void>(resolve => server.close(() => resolve())) }
}

const id = 'A'.repeat(22), token = 'B'.repeat(43)
const soon = () => new Date(Date.now() + 60_000).toISOString()
const share = (relayUrl: string) => createShareLink({ relayUrl, fields: ['password'], expiresInSeconds: 60, maxViews: 1, entry: draftToEntry({
  kind: 'login', title: 'relay', url: '', username: '', password: crypto.randomUUID(), parentId: null, space: 'personal', tags: '',
  description: '', environment: 'other', ownerLabel: '', favorite: false }) })

it('makes no link from a relay answer that is not a KagiHub one', async () => {
  for (const answer of [{ id, revokeToken: token, expiresAt: 'soon' }, { id: '../x', revokeToken: token, expiresAt: soon() }, { id, revokeToken: 7, expiresAt: soon() }, null]) {
    await withServer(answer, async origin => { await expect(share(origin)).rejects.toThrow('置き場から思わぬ答えが返りました') })
  }
  await withServer({ id, revokeToken: token, expiresAt: soon() }, async origin => { expect((await share(origin)).record.id).toBe(id) })
})

it('shows no QR for a card box the relay answered wrongly', async () => {
  for (const answer of [{ id, ownerToken: token, expiresAt: 'soon' }, { id: 'a/b', ownerToken: token, expiresAt: soon() }]) {
    await withServer(answer, async origin => {
      let shown = 0
      const reader = phoneCardReader({ relayUrl: origin, onQr: () => { shown += 1 } })
      await expect(reader.sign(new TextEncoder().encode(`${MY_NUMBER_CARD_CHALLENGE_PREFIX}x`), '')).rejects.toThrow('置き場から思わぬ答えが返りました')
      expect(shown).toBe(0)
    })
  }
})
