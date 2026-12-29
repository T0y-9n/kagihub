import { createContext, useContext, type ReactNode } from 'react'
import { useRegisterSW } from 'virtual:pwa-register/react'

interface PwaUpdateState {
  needRefresh: boolean
  setNeedRefresh: (value: boolean) => void
  updateServiceWorker: (reloadPage?: boolean) => Promise<void>
}

const PwaUpdateContext = createContext<PwaUpdateState | null>(null)

export function PwaUpdateProvider({ children }: { children: ReactNode }) {
  const { needRefresh: [needRefresh, setNeedRefresh], updateServiceWorker } = useRegisterSW({ immediate: true })
  return (
    <PwaUpdateContext.Provider value={{ needRefresh, setNeedRefresh, updateServiceWorker }}>
      {children}
    </PwaUpdateContext.Provider>
  )
}

export function usePwaUpdate() {
  return useContext(PwaUpdateContext)
}
