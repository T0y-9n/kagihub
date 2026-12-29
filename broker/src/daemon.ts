#!/usr/bin/env node
import { warmWindowsPeerLookup } from './app-identity.js'
import { loadConfig } from './config.js'
import { describeConfigFailure, describeFailure } from './failure-line.js'
import { desktopParentRefusal, NOT_DESKTOP_PARENT_EXIT_CODE } from './desktop-parent-guard.js'
import { createHttpBridge, listenHttpBridge } from './http-bridge.js'
import { createReleaseWatch, RELEASE_REPLACED_EXIT_CODE, releaseWatchIntervalMs } from './release-watch.js'
import { BrokerStore } from './store.js'

/** Upper bound for in-flight requests to finish once the daemon decided to stop. */
const CLOSE_GRACE_MS = 5_000

async function main(): Promise<void> {
  let config
  try { config = loadConfig() }
  catch (error) { process.stderr.write(`KagiHub broker configuration is invalid: ${describeConfigFailure(error)}\n`); process.exitCode = 1; return }
  let server
  try {
    await warmWindowsPeerLookup()
    // Before createHttpBridge: it opens, and cleans, the signing state that the running broker owns.
    const refusal = await desktopParentRefusal(import.meta.url)
    if (refusal) {
      process.stderr.write(`KagiHub broker refused to listen: ${refusal}. Start KagiHub itself.\n`)
      process.exitCode = NOT_DESKTOP_PARENT_EXIT_CODE
      return
    }
    server = createHttpBridge(config, new BrokerStore())
    await listenHttpBridge(server, config.port)
  }
  catch (error) { process.stderr.write(`KagiHub broker daemon could not start: ${describeFailure(error)}\n`); process.exitCode = 1; return }
  process.stderr.write(`KagiHub broker daemon ready on 127.0.0.1:${config.port}.\n`)
  let closing = false
  let releaseTimer: NodeJS.Timeout | undefined
  const close = (exitCode = 0): void => {
    if (closing) return
    closing = true
    if (releaseTimer) clearInterval(releaseTimer)
    server.close(() => { process.exit(exitCode) })
    // Keep-alive connections would hold close() open; the supervisor is waiting to restart.
    setTimeout(() => { process.exit(exitCode) }, CLOSE_GRACE_MS).unref()
  }
  process.once('SIGINT', () => close())
  process.once('SIGTERM', () => close())

  // The pinned helper hash comes from the trusted launcher at start. When Key-Vault is
  // updated in place, this process keeps old code and an old pin, so every signing write
  // fails closed. Leave instead, so the launcher measures the new release on restart.
  // A helper that changed while the desktop did not is never treated as an update.
  const releaseWatch = createReleaseWatch(config)
  if (releaseWatch) {
    let reportedHelperOnly = false
    releaseTimer = setInterval(() => {
      const state = releaseWatch.check()
      if (state === 'replaced') {
        process.stderr.write('KagiHub release was replaced; broker exits so its launcher can start the new release.\n')
        close(RELEASE_REPLACED_EXIT_CODE)
      } else if (state === 'helper-changed-only' && !reportedHelperOnly) {
        reportedHelperOnly = true
        process.stderr.write('KagiHub atomic replace helper changed without a desktop update; signing writes stay refused.\n')
      } else if (state === 'unchanged') {
        reportedHelperOnly = false
      }
    }, releaseWatchIntervalMs())
    releaseTimer.unref()
  }
}

void main()
