import { BrokerError } from './store.js'

export function parseServerInstallDestination(input: string): { dest: string; user: string; host: string; path: string } {
  const dest = input.normalize('NFKC')
  const parts = /^([a-z_][a-z0-9_-]{0,31})@([a-z0-9-]+(?:\.[a-z0-9-]+)*):((?:\/[A-Za-z0-9._-]+)+)$/u.exec(dest)
  if (!parts || parts[3]!.split('/').some((part) => part === '.' || part === '..')) throw new BrokerError('DEST_INVALID')
  return { dest, user: parts[1]!, host: parts[2]!, path: parts[3]! }
}
