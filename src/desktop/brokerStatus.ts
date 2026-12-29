import { useEffect, useState } from 'react'
import { invoke, isTauri } from '@tauri-apps/api/core'
import { listen } from '@tauri-apps/api/event'

// The desktop keeps watching the broker's port. This is what it reports to the window.
export const BROKER_STATUS_EVENT = 'key-vault://broker-status'

export interface BrokerBlocker { pid: number, exe: string | null }
export interface BrokerStatus { port: number, running: boolean, owned: boolean, failure: string | null, blocker: BrokerBlocker | null }

// The last status the desktop reported, kept up to date by its event (no polling from the page).
export function useBrokerStatus(): BrokerStatus | null {
  const [status, setStatus] = useState<BrokerStatus | null>(null)
  useEffect(() => {
    if (!isTauri()) return
    let active = true
    let unlisten: (() => void) | undefined
    void listen(BROKER_STATUS_EVENT, (event: { payload: BrokerStatus }) => { if (active) setStatus(event.payload) })
      .then((stop) => { if (active) unlisten = stop; else stop() })
    // The first status may have been sent before this window listened.
    void invoke<BrokerStatus>('broker_status').then((current) => { if (active) setStatus((latest) => latest ?? current) }).catch(() => {})
    return () => { active = false; unlisten?.() }
  }, [])
  return status
}
