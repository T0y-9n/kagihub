import { useCallback, useState } from 'react'
import type { SiteBreachRow } from './siteBreaches'

// Breach alert (when a breach is caught, urge the person at once to change the ID and
// the password; it can be turned on and off). The audit already finds the logins whose password predates a
// breach of their site; this decides which of them the person has not yet been told about while the vault is
// open. "Told" lives only in memory: after "Later" or a lock, the next unlock tells again until the password
// is changed (a change after the breach day takes the login out of the audit by itself).

/** Whether this device raises the window (on unless set to 'off'). */
export const BREACH_ALERT_KEY = 'key-vault.breach-alert.v1'

/** One key per space, entry and breach, so a new breach of a site already told about is raised again. */
export function breachAlertKeys(rows: readonly SiteBreachRow[]): string[] {
  return rows.flatMap(row => row.breaches.map(breach => `${row.space}\u0000${row.id}\u0000${breach.name}`))
}

/** The rows, each cut to the breaches not yet told; rows with nothing left are dropped. */
export function pendingBreachAlerts(rows: readonly SiteBreachRow[], told: ReadonlySet<string>): SiteBreachRow[] {
  return rows.flatMap(row => {
    const breaches = row.breaches.filter(breach => !told.has(breachAlertKeys([{ ...row, breaches: [breach] }])[0]!))
    return breaches.length ? [{ ...row, breaches }] : []
  })
}

export function useBreachAlertEnabled(): [boolean, (next: boolean) => void] {
  const [enabled, setEnabled] = useState(() => { try { return localStorage.getItem(BREACH_ALERT_KEY) !== 'off' } catch { return true } })
  const change = useCallback((next: boolean) => {
    try { localStorage.setItem(BREACH_ALERT_KEY, next ? 'on' : 'off') } catch { /* kept for this run only */ }
    setEnabled(next)
  }, [])
  return [enabled, change]
}
