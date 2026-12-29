const DIFF_SECRET_REVEAL_MS = 15_000

function activeDiffSecretIdsAt(deadlines: ReadonlyMap<string, number>, now: number): Set<string> {
  return new Set([...deadlines].filter(([, expiresAt]) => expiresAt > now).map(([id]) => id))
}

/** Return only rows whose individual reveal window is still open. */
export function activeDiffSecretIds(deadlines: ReadonlyMap<string, number>): Set<string> {
  return activeDiffSecretIdsAt(deadlines, Date.now())
}

/** Toggle one row without extending any other row's reveal window. */
export function toggleDiffSecretDeadline(deadlines: ReadonlyMap<string, number>, id: string): Map<string, number> {
  const now = Date.now()
  const next = new Map([...deadlines].filter(([, expiresAt]) => expiresAt > now))
  if (next.has(id)) next.delete(id); else next.set(id, now + DIFF_SECRET_REVEAL_MS)
  return next
}
