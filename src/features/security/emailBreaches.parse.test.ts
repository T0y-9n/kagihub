import { createServer } from 'node:http'
import { expect, it } from 'vitest'
import { checkEmailBreaches, type HibpTransport } from './emailBreaches'

it('stops on a 200 it cannot read instead of reporting a breach with nothing in it', async () => {
  // A loopback server stands where a captive portal would: it answers every address with 200 and a web page.
  const server = createServer((_request, response) => { response.writeHead(200, { 'content-type': 'text/html' }); response.end('<html>sign in to the network</html>') })
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
  const address = server.address()
  if (!address || typeof address === 'string') throw new Error('no port')
  const transport: HibpTransport = async () => {
    const response = await fetch(`http://127.0.0.1:${address.port}/`)
    return { status: response.status, body: await response.text(), retryAfter: null }
  }
  try {
    const report = await checkEmailBreaches(['a@example.test', 'b@example.test'], '', { transport })
    expect(report).toMatchObject({ results: [], stopped: 'error', unchecked: ['a@example.test', 'b@example.test'] })
  } finally { server.closeAllConnections(); server.close() }
})
