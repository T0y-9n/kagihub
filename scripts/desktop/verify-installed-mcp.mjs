import { Client } from 'file:///C:/Program%20Files/Key-Vault/broker/node_modules/@modelcontextprotocol/sdk/dist/esm/client/index.js'
import { StdioClientTransport } from 'file:///C:/Program%20Files/Key-Vault/broker/node_modules/@modelcontextprotocol/sdk/dist/esm/client/stdio.js'

const transport = new StdioClientTransport({
  command: 'C:\\Program Files\\Key-Vault\\runtime\\node.exe',
  args: ['C:\\Program Files\\Key-Vault\\broker\\dist\\windows-mcp-launcher.js'],
  stderr: 'inherit',
})
const client = new Client({ name: 'key-vault-installed-verifier', version: '1.0.0' })

try {
  await client.connect(transport)
  const tools = await client.listTools()
  const login = tools.tools.find((tool) => tool.name === 'credentials.request_login')
  const target = login?.inputSchema?.properties?.target
  if (!login || target?.default !== 'desktop_browser') throw new Error('DESKTOP_BROWSER_TARGET_MISSING')
  const rejected = await client.callTool({
    name: login.name,
    arguments: { targetUrl: 'http://example.invalid/login' },
  })
  if (rejected.isError !== true) throw new Error('NON_HTTPS_TARGET_WAS_NOT_REJECTED')
  process.stdout.write(JSON.stringify({
    ok: true,
    tool: login.name,
    defaultTarget: target.default,
    toolCallReachedBroker: true,
  }) + '\n')
} finally {
  await client.close().catch(() => undefined)
}
