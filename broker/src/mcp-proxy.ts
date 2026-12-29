#!/usr/bin/env node
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js'
import { loadConfig } from './config.js'
import { describeConfigFailure, describeFailure } from './failure-line.js'
import { createMcpServer } from './mcp-server.js'
import { RemoteBrokerOperations } from './remote-operations.js'

async function main(): Promise<void> {
  let config
  try { config = loadConfig() }
  catch (error) { process.stderr.write(`KagiHub broker proxy configuration is invalid: ${describeConfigFailure(error)}\n`); process.exitCode = 1; return }
  const operations = new RemoteBrokerOperations(config)
  try {
    const server = createMcpServer(operations)
    const transport = new StdioServerTransport(process.stdin, process.stdout, { maxBufferSize: 64 * 1024 })
    const closed = new Promise<void>((resolve) => { transport.onclose = resolve })
    await server.connect(transport)
    await closed
    await server.close().catch(() => undefined)
  } catch (error) {
    process.stderr.write(`KagiHub broker proxy could not start: ${describeFailure(error)}\n`)
    process.exitCode = 1
  } finally {
    await operations.close().catch(() => undefined)
  }
}

void main()
