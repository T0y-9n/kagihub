// Keeps the kv CLI's app-pairing token between runs, so a second `kv` does not ask the broker to pair again.
// The token is sealed with Windows DPAPI (CurrentUser) and never written in the clear. Off Windows nothing is
// saved: the token lives only as long as one process, as before.
// The per-value desktop approval (handoff) is not affected; only the pairing step is skipped.
import { mkdir, readFile, rename, unlink, writeFile } from 'node:fs/promises'
import { join } from 'node:path'
import { dpapi } from '../../broker/src/windows-dpapi.js'

const TOKEN_PATTERN = /^[A-Za-z0-9_-]{43}$/u

/** `KV_CLI_STATE_DIR` overrides the folder (tests use a throwaway one). Default `%LOCALAPPDATA%\Key Vault\cli`. */
function stateDir(): string | null {
  if (process.platform !== 'win32') return null
  const override = process.env.KV_CLI_STATE_DIR
  if (override) return override
  const local = process.env.LOCALAPPDATA
  return local ? join(local, 'Key Vault', 'cli') : null
}

function tokenPath(port: number): string | null {
  const dir = stateDir()
  return dir ? join(dir, `broker-${port}.json`) : null
}

/** The saved token for this broker port, or null when none is saved or it cannot be opened. */
export async function loadSavedToken(port: number): Promise<string | null> {
  const path = tokenPath(port)
  if (!path) return null
  try {
    const stored = JSON.parse(await readFile(path, 'utf8')) as { schema_version?: unknown; port?: unknown; token_dpapi_b64?: unknown }
    if (stored.schema_version !== 1 || stored.port !== port || typeof stored.token_dpapi_b64 !== 'string') return null
    const token = (await dpapi('unprotect', Buffer.from(stored.token_dpapi_b64, 'base64'))).toString('utf8')
    return TOKEN_PATTERN.test(token) ? token : null
  } catch {
    return null
  }
}

export async function saveToken(port: number, token: string): Promise<void> {
  const path = tokenPath(port)
  if (!path || !TOKEN_PATTERN.test(token)) return
  const sealed = await dpapi('protect', Buffer.from(token, 'utf8'))
  await mkdir(join(path, '..'), { recursive: true })
  const temporary = `${path}.${process.pid}.tmp`
  await writeFile(temporary, `${JSON.stringify({ schema_version: 1, port, token_dpapi_b64: sealed.toString('base64') })}\n`, { encoding: 'utf8', mode: 0o600 })
  await rename(temporary, path)
}

/** Drops a token the broker refused, so the next run pairs again instead of retrying it. */
export async function forgetToken(port: number): Promise<void> {
  const path = tokenPath(port)
  if (!path) return
  try { await unlink(path) } catch (error) {
    if ((error as NodeJS.ErrnoException).code !== 'ENOENT') throw error
  }
}
