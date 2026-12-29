import { createContext } from 'react'

/**
 * Called after a secret of the shown item is copied, so the app can record the use in the personal
 * recent-use map. Absent (undefined) outside the detail pane, for example in the edit dialog.
 */
export const EntryUseContext = createContext<(() => void) | undefined>(undefined)
