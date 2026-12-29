#!/usr/bin/env node
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js'
import { warmWindowsPeerLookup } from './app-identity.js'
import { loadConfig } from './config.js'
import { describeConfigFailure, describeFailure } from './failure-line.js'
import { desktopParentRefusal, NOT_DESKTOP_PARENT_EXIT_CODE } from './desktop-parent-guard.js'
import { createHttpBridge, listenHttpBridge } from './http-bridge.js'
import { createMcpServer } from './mcp-server.js'
import { BrokerStore } from './store.js'

async function main(): Promise<void> {
  let config
  try {
    config = loadConfig()
  } catch (error) {
    process.stderr.write(`KagiHub broker configuration is invalid: ${describeConfigFailure(error)}\n`)
    process.exitCode = 1
    return
  }

  try {
    await warmWindowsPeerLookup()
    // Before createHttpBridge: it opens, and cleans, the signing state that the running broker owns.
    const refusal = await desktopParentRefusal(import.meta.url)
    if (refusal) {
      process.stderr.write(`KagiHub broker refused to listen: ${refusal}. Start KagiHub itself.\n`)
      process.exitCode = NOT_DESKTOP_PARENT_EXIT_CODE
      return
    }
  } catch (error) {
    process.stderr.write(`KagiHub broker could not start: ${describeFailure(error)}\n`)
    process.exitCode = 1
    return
  }

  const store = new BrokerStore()
  const httpServer = createHttpBridge(config, store)
  const mcpServer = createMcpServer(store)
  const transport = new StdioServerTransport(process.stdin, process.stdout, { maxBufferSize: 64 * 1024 })

  try {
    await listenHttpBridge(httpServer, config.port)
    await mcpServer.connect(transport)
  } catch (error) {
    process.stderr.write(`KagiHub broker could not start: ${describeFailure(error)}\n`)
    await new Promise<void>((resolve) => httpServer.close(() => resolve()))
    process.exitCode = 1
    return
  }

  process.stderr.write(`KagiHub broker ready on 127.0.0.1:${config.port}.\n`)
  let closing = false
  const close = async (): Promise<void> => {
    if (closing) return
    closing = true
    await mcpServer.close().catch(() => undefined)
    await new Promise<void>((resolve) => httpServer.close(() => resolve()))
  }
  transport.onclose = () => { void close() }
  process.once('SIGINT', () => { void close() })
  process.once('SIGTERM', () => { void close() })
}

void main()
