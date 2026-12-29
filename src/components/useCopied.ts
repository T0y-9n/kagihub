import { useEffect, useRef, useState } from 'react'

/** What a copy button shows: a tick for a moment after copying, or that copying failed. */
export function useCopied(shownFor = 1500): { copied: boolean, failed: boolean, copy: (write: () => Promise<unknown>) => Promise<boolean> } {
  const [state, setState] = useState<'idle' | 'copied' | 'failed'>('idle')
  const mounted = useRef(true)
  const timer = useRef<number | undefined>(undefined)
  useEffect(() => {
    mounted.current = true
    return () => { mounted.current = false; window.clearTimeout(timer.current) }
  }, [])
  const copy = async (write: () => Promise<unknown>) => {
    window.clearTimeout(timer.current)
    try { await write() } catch {
      if (mounted.current) setState('failed')
      return false
    }
    if (mounted.current) {
      setState('copied')
      timer.current = window.setTimeout(() => setState('idle'), shownFor)
    }
    return true
  }
  return { copied: state === 'copied', failed: state === 'failed', copy }
}
