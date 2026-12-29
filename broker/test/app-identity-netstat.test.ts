/**
 * §25.10.8 on Windows: the owning PID of a loopback connection is read from the real `netstat.exe -ano -p TCP`
 * table. Real sockets, real netstat output: the connection this process opens must resolve to this process,
 * and a port pair nobody holds must resolve to nothing.
 */
import { execFile } from 'node:child_process'
import { connect, createServer, type Socket } from 'node:net'
import { promisify } from 'node:util'
import { afterEach, describe, expect, it } from 'vitest'
import { netstatOwningPid } from '../src/app-identity.js'

const execFileAsync = promisify(execFile)
const cleanups: Array<() => void> = []

afterEach(() => { for (const cleanup of cleanups.splice(0)) cleanup() })

describe.runIf(process.platform === 'win32')('netstat owning PID', () => {
  it('names this process for its own loopback connection and nobody for a free port pair', async () => {
    const accepted: Socket[] = []
    const server = createServer((socket) => accepted.push(socket))
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', () => resolve()))
    const brokerPort = (server.address() as { port: number }).port
    const client = await new Promise<Socket>((resolve) => { const socket = connect(brokerPort, '127.0.0.1', () => resolve(socket)) })
    cleanups.push(() => { client.destroy(); for (const socket of accepted) socket.destroy(); server.close() })

    const { stdout } = await execFileAsync('netstat.exe', ['-ano', '-p', 'TCP'], { windowsHide: true, maxBuffer: 4 * 1024 * 1024 })
    expect(netstatOwningPid(stdout, client.localPort!, brokerPort)).toBe(process.pid)
    expect(netstatOwningPid(stdout, client.localPort!, brokerPort + 1)).toBeNull()
  })
})
