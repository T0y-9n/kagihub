import { spawn } from 'node:child_process'
import { join } from 'node:path'

const root = join(process.env.LOCALAPPDATA ?? '', 'Ryuko', 'KeyVault')
const child = spawn(join(root, 'mcp-node.exe'), [join(root, 'Start-KeyVaultMcp.mjs')], { stdio: ['pipe', 'pipe', 'pipe'], windowsHide: true })
process.stdout.write(`READY ${child.pid}\n`)
const timeout = setTimeout(() => child.kill(), 5 * 60_000)
await new Promise((resolve) => child.once('exit', resolve))
clearTimeout(timeout)
