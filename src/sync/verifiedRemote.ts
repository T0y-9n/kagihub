/**
 * What this running app has already read in full and verified, so an unchanged Vault is not downloaded on every pass.
 *
 * The hash is the server's own word. It only decides whether to download again, never what to accept: a skipped
 * download changes nothing on this device. A server that lies about the hash can delay the discovery of a swapped
 * Vault by at most FULL_CHECK_INTERVAL_MS. Kept in memory only, so every start begins with a full read.
 */
export interface RemoteSeen {
  baseUrl: string
  spaceId: string
  revision: number
  /** Absent for servers that do not send it; those are always read in full. */
  envelopeHash: string | undefined
  /** The revision MAC of the envelope this device holds as its base. */
  baseMac: string | undefined
}

export const FULL_CHECK_INTERVAL_MS = 10 * 60_000

const verified = new Map<string, { seen: string; at: number }>()

const key = ({ baseUrl, spaceId }: RemoteSeen) => JSON.stringify([baseUrl, spaceId])
const value = ({ revision, envelopeHash, baseMac }: RemoteSeen) => JSON.stringify([revision, envelopeHash, baseMac])

export function rememberVerifiedRemote(remote: RemoteSeen, now = Date.now()): void {
  if (remote.envelopeHash && remote.baseMac) verified.set(key(remote), { seen: value(remote), at: now })
  else verified.delete(key(remote))
}

export function isVerifiedRemote(remote: RemoteSeen, now = Date.now()): boolean {
  if (!remote.envelopeHash || !remote.baseMac) return false
  const known = verified.get(key(remote))
  return known !== undefined && known.seen === value(remote) && now >= known.at && now - known.at < FULL_CHECK_INTERVAL_MS
}
