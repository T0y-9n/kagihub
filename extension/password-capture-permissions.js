function exactHttpsOrigin(value) {
  if (typeof value !== 'string' || value.length > 2048) return ''
  try {
    const url = new URL(value)
    return url.protocol === 'https:' && !url.hostname.includes('*') && !url.username && !url.password && !url.search && !url.hash && url.origin === value ? value : ''
  } catch {
    return ''
  }
}

function originFromGrantedPattern(value) {
  if (typeof value !== 'string' || !value.endsWith('/*')) return ''
  return exactHttpsOrigin(value.slice(0, -2))
}

function tabHttpsOrigin(value) {
  if (typeof value !== 'string') return ''
  try {
    const url = new URL(value)
    return url.protocol === 'https:' && !url.username && !url.password ? url.origin : ''
  } catch {
    return ''
  }
}

export function passwordCaptureInitializationTabIds(tabs, originValue) {
  const origin = exactHttpsOrigin(originValue)
  if (!origin || !Array.isArray(tabs)) return []
  return [...new Set(tabs.filter(tab => Number.isSafeInteger(tab?.id) && tab.id >= 0 &&
    tabHttpsOrigin(tab.url) === origin && tabHttpsOrigin(tab.pendingUrl ?? tab.url) === origin).map(tab => tab.id))]
}

export function mergeGrantedPasswordCaptureOrigins(currentOrigins, grantedPatterns) {
  const current = [...new Set((Array.isArray(currentOrigins) ? currentOrigins : []).map(exactHttpsOrigin).filter(Boolean))].slice(0, 100)
  const next = [...current]
  for (const pattern of Array.isArray(grantedPatterns) ? grantedPatterns : []) {
    const origin = originFromGrantedPattern(pattern)
    if (origin && !next.includes(origin) && next.length < 100) next.push(origin)
  }
  return next
}

export function createPasswordCaptureOriginStore({ runExclusive, readOrigins, writeOrigins }) {
  return {
    update(transform) {
      return runExclusive(async () => {
        const current = await readOrigins()
        const proposed = await transform(current)
        if (!Array.isArray(proposed) || proposed.length > 100 ||
          proposed.some(origin => exactHttpsOrigin(origin) !== origin)) {
          return { ok: false, previous: current, origins: current, removed: [], changed: false }
        }
        const next = [...new Set(proposed)]
        const changed = next.length !== current.length || next.some((origin, index) => origin !== current[index])
        if (changed) await writeOrigins(next)
        return {
          ok: true,
          previous: current,
          origins: next,
          removed: current.filter(origin => !next.includes(origin)),
          changed,
        }
      })
    },
  }
}

export function registerGrantedPasswordCaptureOrigins({ onAdded, updateOrigins, refresh }) {
  let pending = Promise.resolve()
  onAdded.addListener(({ origins = [] } = {}) => {
    pending = pending.then(async () => {
      const result = await updateOrigins(current => mergeGrantedPasswordCaptureOrigins(current, origins))
      if (result.ok !== true || !result.changed) return
      await refresh()
    }).catch(() => undefined)
    return pending
  })
  return () => pending
}
