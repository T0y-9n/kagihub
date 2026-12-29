import { cliExitCode, failureText, runCli } from './cli.js'
import { decodeBrokerToken } from '../../broker/src/config.js'

async function launcherCredentials(): Promise<{ brokerToken?: string; brokerPort?: number }> {
  if (process.env.KEY_VAULT_CLI_FROM_LAUNCHER !== '1') return {}
  let data = Buffer.alloc(0)
  for await (const chunk of process.stdin) {
    data = Buffer.concat([data, Buffer.from(chunk as Uint8Array)])
    if (data.length > 256) throw new Error('INVALID_CLI_LAUNCHER_FRAME')
  }
  try {
    if (data.length < 4 || data.readUInt32LE(0) !== data.length - 4) throw new Error('INVALID_CLI_LAUNCHER_FRAME')
    let payload: { port?: number; token?: string } | null
    try { payload = JSON.parse(data.subarray(4).toString('utf8')) as typeof payload }
    catch { throw new Error('INVALID_CLI_LAUNCHER_FRAME') }
    if (typeof payload?.port !== 'number' || !Number.isInteger(payload.port) || payload.port < 1 || payload.port > 65535) {
      throw new Error('INVALID_CLI_LAUNCHER_FRAME')
    }
    if (typeof payload.token !== 'string') throw new Error('INVALID_CLI_LAUNCHER_FRAME')
    const verified = decodeBrokerToken(payload.token)
    verified.fill(0)
    return { brokerToken: payload.token, brokerPort: payload.port }
  } finally {
    data.fill(0)
  }
}

async function main(): Promise<void> {
  try {
    const credentials = await launcherCredentials()
    const result = await runCli(process.argv.slice(2), { ...credentials, onWait: (line) => process.stderr.write(line) })
    process.stdout.write(result.stdout)
    process.stderr.write(result.stderr)
    process.exitCode = result.exitCode
  } catch (error) {
    process.stderr.write(failureText(error))
    process.exitCode = cliExitCode(error)
  }
}

void main()
