import assert from 'node:assert/strict'
import { once } from 'node:events'
import net from 'node:net'
import test from 'node:test'
import { startLoopbackTestProxy } from '../extension/e2e/loopback-test-proxy.mjs'

async function connectThroughSocks(proxyPort, host, targetPort, { fragmentGreeting = false } = {}) {
  const socket = net.createConnection({ host: '127.0.0.1', port: proxyPort })
  await once(socket, 'connect')
  const response = new Promise((resolve, reject) => {
    let stage = 'method'
    let received = Buffer.alloc(0)
    const timeout = setTimeout(() => reject(new Error('SOCKS接続がタイムアウトしました')), 3000)
    socket.on('error', reject)
    socket.on('data', chunk => {
      received = Buffer.concat([received, chunk])
      if (stage === 'method' && received.length >= 2) {
        assert.deepEqual([...received.subarray(0, 2)], [5, 0])
        received = received.subarray(2)
        stage = 'connect'
        const name = Buffer.from(host)
        const address = host === '127.0.0.1'
          ? Buffer.from([1, 127, 0, 0, 1])
          : Buffer.concat([Buffer.from([3, name.length]), name])
        const port = Buffer.from([targetPort >> 8, targetPort & 0xff])
        socket.write(Buffer.concat([Buffer.from([5, 1, 0]), address, port]))
      }
      if (stage === 'connect' && received.length >= 10) {
        clearTimeout(timeout)
        const reply = received[1]
        socket.removeListener('error', reject)
        resolve(reply)
      }
    })
  })
  if (fragmentGreeting) {
    socket.write(Buffer.from([5, 1]))
    await new Promise(resolve => setTimeout(resolve, 10))
    socket.write(Buffer.from([0]))
  } else socket.write(Buffer.from([5, 1, 0]))
  return { socket, reply: await response }
}

test('試験プロキシは許可したloopbackだけを中継し、7341番への接続を転送前に拒否する', async t => {
  const service = net.createServer(socket => socket.pipe(socket))
  await new Promise((resolve, reject) => service.once('error', reject).listen(0, '127.0.0.1', resolve))
  const servicePort = service.address().port
  let deniedServiceConnections = 0
  const deniedService = net.createServer(() => { deniedServiceConnections++ })
  await new Promise((resolve, reject) => deniedService.once('error', reject).listen(0, '127.0.0.1', resolve))
  const deniedPort = deniedService.address().port
  const proxy = await startLoopbackTestProxy([servicePort])
  t.after(async () => {
    await proxy.close()
    await Promise.all([service, deniedService].map(server => new Promise(resolve => server.close(resolve))))
  })

  const allowed = await connectThroughSocks(proxy.port, 'localhost', servicePort)
  assert.equal(allowed.reply, 0)
  allowed.socket.write('loopback-only')
  const [echo] = await once(allowed.socket, 'data')
  assert.equal(echo.toString(), 'loopback-only')
  allowed.socket.destroy()

  for (const port of [deniedPort, 7341]) {
    const denied = await connectThroughSocks(proxy.port, '127.0.0.1', port)
    assert.notEqual(denied.reply, 0)
    denied.socket.destroy()
  }
  assert.equal(deniedServiceConnections, 0)
  assert.equal(proxy.deniedCount(deniedPort), 1)
  assert.equal(proxy.deniedCount(7341), 1)
})

test('指定した試験DNS名だけをloopbackへ中継し、同じポートの別名は拒否する', async t => {
  const service = net.createServer(socket => socket.pipe(socket))
  await new Promise((resolve, reject) => service.once('error', reject).listen(0, '127.0.0.1', resolve))
  const servicePort = service.address().port
  const proxy = await startLoopbackTestProxy([servicePort], { mappedHost: 'capture.example.test' })
  t.after(async () => {
    await proxy.close()
    await new Promise(resolve => service.close(resolve))
  })

  const allowed = await connectThroughSocks(proxy.port, 'capture.example.test', servicePort)
  assert.equal(allowed.reply, 0)
  allowed.socket.write('mapped-loopback')
  const [echo] = await once(allowed.socket, 'data')
  assert.equal(echo.toString(), 'mapped-loopback')
  allowed.socket.destroy()

  const denied = await connectThroughSocks(proxy.port, 'other.example.test', servicePort)
  assert.notEqual(denied.reply, 0)
  denied.socket.destroy()
  assert.equal(proxy.forwardedCount(servicePort), 1)
  assert.equal(proxy.deniedCount(servicePort), 1)
})

test('試験プロキシはSOCKS greetingが分割到着しても残りを待って処理する', async t => {
  const service = net.createServer(socket => socket.pipe(socket))
  await new Promise((resolve, reject) => service.once('error', reject).listen(0, '127.0.0.1', resolve))
  const servicePort = service.address().port
  const proxy = await startLoopbackTestProxy([servicePort])
  t.after(async () => {
    await proxy.close()
    await new Promise(resolve => service.close(resolve))
  })

  const fragmented = await connectThroughSocks(proxy.port, 'localhost', servicePort, { fragmentGreeting: true })
  assert.equal(fragmented.reply, 0)
  fragmented.socket.destroy()
  assert.equal(proxy.forwardedCount(servicePort), 1)
})
