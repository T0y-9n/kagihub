import { createContext } from 'react'
import type { SpaceKind } from '../features/vault/types'

/**
 * Shown item icons, by `customIconKey(space, sha256)` → `data:` URL. App decrypts each image once (its
 * name is its SHA-256, so a URL never goes stale) and EntryIcon looks it up here; an icon not (yet)
 * found falls back to the line icon.
 */
export const CustomIconContext = createContext<ReadonlyMap<string, string>>(new Map())

export function customIconKey(space: SpaceKind, id: string): string {
  return `${space}:${id}`
}
