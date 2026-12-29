// The page's half of one desktop launch (src-tauri/src/startup_timing.rs writes the line).
// Times only, as epoch milliseconds, so the desktop can put them next to its own stages.
import { invoke, isTauri } from '@tauri-apps/api/core'

const NAVIGATION_STAGES = ['fetchStart', 'responseEnd', 'domInteractive', 'domContentLoadedEventEnd'] as const

/** Navigation timing plus the page's own performance marks, each as [name, epoch ms]. */
export function collectStartupMarks(clock: Performance = performance): Array<[string, number]> {
  const origin = clock.timeOrigin
  const marks: Array<[string, number]> = []
  const navigation = clock.getEntriesByType('navigation')[0] as PerformanceNavigationTiming | undefined
  if (navigation) {
    for (const stage of NAVIGATION_STAGES) {
      if (navigation[stage] > 0) marks.push([stage, origin + navigation[stage]])
    }
  }
  for (const mark of clock.getEntriesByType('mark')) marks.push([mark.name, origin + mark.startTime])
  return marks
}

/** Marks `name` now, for the next report. */
export function markStartup(name: string): void {
  performance.mark(name)
}

let reported = false

/** Sends the marks once per page; a failure only loses the measurement. */
export function reportStartupTiming(): void {
  if (reported || !isTauri()) return
  reported = true
  void invoke('startup_report', { page: collectStartupMarks() }).catch(() => undefined)
}
