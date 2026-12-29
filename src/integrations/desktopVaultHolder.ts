import { invoke, isTauri } from '@tauri-apps/api/core'

/**
 * How often the open desktop re-tells the broker it is open. The broker trusts a report for 30 s
 * (broker/src/vault-holder-state.ts), so three missed reports are needed before kv sees "no answer".
 */
export const VAULT_HOLDER_REPORT_MS = 10_000

/**
 * Tells the broker whether this vault is open now (app_handoff_report_vault_holder reads the current
 * session state itself). Best effort: a broker that is down or replaced only makes kv fall back to
 * the Code:Rei signer session, as before.
 */
export function reportVaultHolder(): void {
  if (!isTauri()) return
  void invoke('app_handoff_report_vault_holder').catch(() => undefined)
}
