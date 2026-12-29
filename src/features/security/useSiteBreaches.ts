import { useCallback, useEffect, useRef, useState } from 'react'
import { fetchSiteBreaches, needsBreachRefresh, type SiteBreachList } from './siteBreaches'
import { fetchTwoFactorSites, type TwoFactorList } from './twoFactorSites'

// Keeps a public list (breaches, two-factor sites) on this device and asks for it again once a day while the
// vault is unlocked. Only the public list is stored, never anything
// from the vault, so it may live outside the encrypted vault and survive a lock.
export const SITE_BREACH_STORE_KEY = 'key-vault.site-breaches.v1'
export const TWO_FACTOR_STORE_KEY = 'key-vault.two-factor-sites.v1'
const CHECK_EVERY_MS = 3_600_000
/** Whether this device asks for the public lists by itself (the daily fetch can be turned off). */
export const PUBLIC_LIST_AUTO_KEY = 'key-vault.public-lists-auto.v1'

export function readStoredList<T extends { fetchedAt: string }>(key: string, listField: keyof T,
  storage: Pick<Storage, 'getItem'> = localStorage): T | null {
  try {
    const value = JSON.parse(storage.getItem(key) || 'null') as T | null
    return value && typeof value.fetchedAt === 'string' && Array.isArray(value[listField]) ? value : null
  } catch {
    return null
  }
}

export interface DailyListState<T> {
  list: T | null
  /** true when the last attempt to fetch failed; the stored list (if any) is still used. */
  failed: boolean
  fetching: boolean
  refresh: () => void
}

function useDailyPublicList<T extends { fetchedAt: string }>(key: string, listField: keyof T, fetcher: () => Promise<T>,
  unlocked: boolean): DailyListState<T> {
  const [list, setList] = useState<T | null>(() => readStoredList<T>(key, listField))
  const [failed, setFailed] = useState(false)
  const [fetching, setFetching] = useState(false)
  const running = useRef(false)
  const fetchNow = useCallback(async () => {
    if (running.current) return
    running.current = true
    setFetching(true)
    try {
      const next = await fetcher()
      try { localStorage.setItem(key, JSON.stringify(next)) } catch { /* kept in memory for this run */ }
      setList(next)
      setFailed(false)
    } catch {
      setFailed(true)
    } finally {
      running.current = false
      setFetching(false)
    }
  }, [key, fetcher])
  useEffect(() => {
    if (!unlocked) return
    const check = () => { if (needsBreachRefresh(readStoredList<T>(key, listField)?.fetchedAt ?? null)) void fetchNow() }
    check()
    const timer = window.setInterval(check, CHECK_EVERY_MS)
    return () => window.clearInterval(timer)
  }, [unlocked, fetchNow, key, listField])
  return { list, failed, fetching, refresh: () => void fetchNow() }
}

/** On unless this device was set to 'off'; the manual "Refresh now" keeps working either way. */
export function usePublicListAuto(): [boolean, (next: boolean) => void] {
  const [auto, setAuto] = useState(() => { try { return localStorage.getItem(PUBLIC_LIST_AUTO_KEY) !== 'off' } catch { return true } })
  const change = useCallback((next: boolean) => {
    try { localStorage.setItem(PUBLIC_LIST_AUTO_KEY, next ? 'on' : 'off') } catch { /* kept for this run only */ }
    setAuto(next)
  }, [])
  return [auto, change]
}

export type SiteBreachState = DailyListState<SiteBreachList>
export type TwoFactorState = DailyListState<TwoFactorList>

/** `automatic` is true while the vault is unlocked and the device lets the lists be fetched by themselves. */
export function useSiteBreaches(automatic: boolean): SiteBreachState {
  return useDailyPublicList<SiteBreachList>(SITE_BREACH_STORE_KEY, 'breaches', fetchSiteBreaches, automatic)
}

export function useTwoFactorSites(automatic: boolean): TwoFactorState {
  return useDailyPublicList<TwoFactorList>(TWO_FACTOR_STORE_KEY, 'sites', fetchTwoFactorSites, automatic)
}
