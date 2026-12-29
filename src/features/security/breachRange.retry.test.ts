import { createServer } from 'node:http'
import { expect, it } from 'vitest'
import { fetchRange } from './breachCheck'

// A loopback server answers with the statuses it is given, in order; nothing leaves this machine.
async function withStatuses(statuses: number[], run: (endpoint: string, asked: () => number) => Promise<void>) {
  let asked = 0
  const server = createServer((_request, response) => {
    const status = statuses[Math.min(asked, statuses.length - 1)]!
    asked += 1
    response.writeHead(status, { 'content-type': 'text/plain' })
    response.end(status === 200 ? `${'A'.repeat(35)}:3\r\n` : '')
  })
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
  const address = server.address()
  if (!address || typeof address === 'string') throw new Error('no port')
  try { await run(`http://127.0.0.1:${address.port}/range/`, () => asked) }
  finally { server.closeAllConnections(); await new Promise<void>(resolve => server.close(() => resolve())) }
}

it('asks again when the service is busy', async () => {
  await withStatuses([429, 503, 200], async (endpoint, asked) => {
    expect((await fetchRange('ABCDE', endpoint, [5, 5])).get('A'.repeat(35))).toBe(3)
    expect(asked()).toBe(3)
  })
})

it('gives up after two more tries', async () => {
  await withStatuses([429], async (endpoint, asked) => {
    await expect(fetchRange('ABCDE', endpoint, [5, 5])).rejects.toThrow('range 429')
    expect(asked()).toBe(3)
  })
})

it('does not ask again after any other failure', async () => {
  await withStatuses([500, 200], async (endpoint, asked) => {
    await expect(fetchRange('ABCDE', endpoint, [5, 5])).rejects.toThrow('range 500')
    expect(asked()).toBe(1)
  })
})
