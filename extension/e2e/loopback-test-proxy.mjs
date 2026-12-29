import net, { isIP } from 'node:net'

function response(code) {
  return Buffer.from([5, code, 0, 1, 0, 0, 0, 0, 0, 0])
}

// `allowedPorts` is a list of loopback ports, or 'any' for every loopback port. 7341 (the live
// broker's default port) is refused either way.
export async function startLoopbackTestProxy(allowedPorts, { mappedHost, mappedHosts = [], httpsHosts = [] } = {}) {
  const anyPort = allowedPorts === 'any'
  if (!anyPort && (!Array.isArray(allowedPorts) || allowedPorts.length === 0 || allowedPorts.some(port =>
    !Number.isSafeInteger(port) || port < 1 || port > 65_535 || port === 7341))) {
    throw new Error('試験プロキシの接続先ポートが不正です。')
  }
  const hostnames = [...(mappedHost === undefined ? [] : [mappedHost]), ...mappedHosts]
  if (!Array.isArray(mappedHosts) || hostnames.some(host => typeof host !== 'string' || host !== host.toLowerCase() ||
      host.length > 253 || isIP(host) || host === 'localhost' ||
      !host.split('.').every(label => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label)))) {
    throw new Error('試験用DNS名の指定が不正です。')
  }
  if (!Array.isArray(httpsHosts) || httpsHosts.some(host => typeof host !== 'string' ||
    !/^(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+[a-z]{2,}$/u.test(host) || hostnames.includes(host))) {
    throw new Error('試験用の外部 HTTPS ホストが不正です。')
  }
  const allowed = anyPort ? { has: port => port >= 1 && port <= 65_535 } : new Set(allowedPorts)
  const denied = new Map()
  const forwarded = new Map()
  const clients = new Set()
  const upstreams = new Set()
  const server = net.createServer(client => {
    clients.add(client)
    let upstream
    let state = 'greeting'
    let pending = Buffer.alloc(0)
    client.setTimeout(240_000, () => client.destroy())
    client.on('close', () => {
      clients.delete(client)
      upstream?.destroy()
    })
    client.on('error', () => upstream?.destroy())
    const handleData = chunk => {
      if (state === 'connecting') return
      pending = Buffer.concat([pending, chunk])
      if (state === 'greeting') {
        if (pending.length < 2) return
        const methodCount = pending[1]
        if (pending[0] !== 5 || methodCount < 1) {
          client.end(Buffer.from([5, 255]))
          return
        }
        if (pending.length < 2 + methodCount) return
        const methods = pending.subarray(2, 2 + methodCount)
        pending = pending.subarray(2 + methodCount)
        if (!methods.includes(0)) {
          client.end(Buffer.from([5, 255]))
          return
        }
        client.write(Buffer.from([5, 0]))
        state = 'request'
      }
      if (state !== 'request' || pending.length < 4) return
      const type = pending[3]
      let addressLength
      if (type === 1) addressLength = 4
      else if (type === 4) addressLength = 16
      else if (type === 3) {
        if (pending.length < 5) return
        addressLength = 1 + pending[4]
      } else {
        client.end(response(8))
        state = 'closed'
        return
      }
      const requestLength = 4 + addressLength + 2
      if (pending.length < requestLength) return
      const address = type === 1
        ? [...pending.subarray(4, 8)].join('.')
        : type === 3 ? pending.subarray(5, 5 + addressLength - 1).toString('ascii').toLowerCase() : ''
      const portOffset = 4 + addressLength
      const port = pending.readUInt16BE(portOffset)
      const remainder = pending.subarray(requestLength)
      pending = Buffer.alloc(0)
      state = 'connecting'
      client.pause()
      const external = type === 3 && port === 443 && httpsHosts.includes(address)
      const local = type !== 4 && port !== 7341 && allowed.has(port) &&
        (['127.0.0.1', 'localhost'].includes(address) || hostnames.includes(address))
      if (!external && !local) {
        denied.set(port, (denied.get(port) ?? 0) + 1)
        client.end(response(2))
        state = 'closed'
        client.resume()
        return
      }
      upstream = net.createConnection({ host: external ? address : '127.0.0.1', port })
      upstreams.add(upstream)
      upstream.on('close', () => upstreams.delete(upstream))
      upstream.on('error', () => {
        if (state === 'connecting') {
          state = 'closed'
          client.end(response(5))
          client.resume()
        }
        else client.destroy()
      })
      upstream.once('connect', () => {
        if (client.destroyed) { upstream.destroy(); return }
        state = 'connected'
        forwarded.set(port, (forwarded.get(port) ?? 0) + 1)
        client.write(response(0))
        if (remainder.length) upstream.write(remainder)
        client.off('data', handleData)
        client.pipe(upstream)
        upstream.pipe(client)
        client.resume()
      })
    }
    client.on('data', handleData)
  })
  await new Promise((resolve, reject) => {
    server.once('error', reject)
    server.listen(0, '127.0.0.1', resolve)
  })
  const address = server.address()
  if (!address || typeof address === 'string') throw new Error('試験プロキシの待受先を取得できません。')
  return {
    port: address.port,
    url: `socks5://127.0.0.1:${address.port}`,
    deniedCount: port => denied.get(port) ?? 0,
    forwardedCount: port => forwarded.get(port) ?? 0,
    async close() {
      for (const client of clients) client.destroy()
      for (const upstream of upstreams) upstream.destroy()
      if (server.listening) await new Promise(resolve => server.close(resolve))
    },
  }
}
