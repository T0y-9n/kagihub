// The translation layer as the screens use it: everything in translate.ts plus the React hook.
// Code without a screen imports './translate' instead, so that it does not pull in React.
import { useSyncExternalStore } from 'react'
import { getLocale, subscribe, type Locale } from './translate.ts'

export * from './translate.ts'

/** Re-render the calling component (and so its children) whenever the language changes. */
export function useLocale(): Locale {
  return useSyncExternalStore(subscribe, getLocale, getLocale)
}
