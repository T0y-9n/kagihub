/** Without a limit, a proxy that accepts a connection and never answers leaves sync waiting forever. */
export const REQUEST_TIMEOUT_MS = 30_000
/** A whole vault is up to about 11 MB each way, which a slow line cannot move in 30 seconds. */
export const VAULT_TRANSFER_TIMEOUT_MS = 180_000

export function requestSignal(signal?: AbortSignal | null, timeoutMs = REQUEST_TIMEOUT_MS): AbortSignal {
  const timeout = AbortSignal.timeout(timeoutMs)
  return signal ? AbortSignal.any([signal, timeout]) : timeout
}
