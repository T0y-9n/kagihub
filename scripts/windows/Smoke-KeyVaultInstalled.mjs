import assert from 'node:assert/strict'
import { readFile } from 'node:fs/promises'
import { join } from 'node:path'
import { pathToFileURL } from 'node:url'

const localAppData = process.env.LOCALAPPDATA
if (!localAppData) throw new Error('LOCALAPPDATA is not available')
const installRoot = join(localAppData, 'Ryuko', 'KeyVault')
const launcher = join(installRoot, 'Start-KeyVaultMcp.mjs')
const active = JSON.parse(await readFile(join(installRoot, '.state', 'active.json'), 'utf8'))
const sdkRoot = join(active.releasePath, 'broker', 'node_modules', '@modelcontextprotocol', 'sdk', 'dist', 'esm', 'client')
const [{ Client }, { StdioClientTransport }] = await Promise.all([
  import(pathToFileURL(join(sdkRoot, 'index.js')).href),
  import(pathToFileURL(join(sdkRoot, 'stdio.js')).href),
])
const client = new Client({ name: 'key-vault-windows-smoke', version: '1.0.0' })
const transport = new StdioClientTransport({
  command: join(installRoot, 'mcp-node.exe'),
  args: [launcher],
  stderr: 'pipe',
})
try {
  await client.connect(transport)
  const tools = (await client.listTools()).tools.map((tool) => tool.name).sort()
  assert.deepEqual(tools, ['credentials.candidates_for_active_tab', 'credentials.request_fill', 'credentials.request_status'])
  const candidates = await client.callTool({ name: 'credentials.candidates_for_active_tab', arguments: {} })
  assert.equal(candidates.isError, true)
  assert.match(candidates.content?.[0]?.text ?? '', /NO_ACTIVE_TAB_SESSION/u)
  process.stdout.write('PASS installed daemon + DPAPI launcher + STDIO MCP proxy\n')
} finally {
  await client.close().catch(() => undefined)
  await transport.close().catch(() => undefined)
}
