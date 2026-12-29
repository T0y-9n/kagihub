const FAILURE_NOTICE_TTL_MS = 5 * 60 * 1000
const MAX_FAILURE_NOTICES = 100
let nextFailureNoticeSequence = 0

function exactSenderOrigin(sender) {
  if (typeof sender?.url !== 'string' || typeof sender?.origin !== 'string') return ''
  try {
    const url = new URL(sender.url)
    return url.protocol === 'https:' && !url.username && !url.password && url.origin === sender.origin
      ? url.origin : ''
  } catch {
    return ''
  }
}

export function createPasswordCaptureFailureNoticeContext(sender) {
  const origin = exactSenderOrigin(sender)
  const tabId = sender?.tab?.id
  const sourceDocumentId = sender?.documentId
  if (sender?.frameId !== 0 || !Number.isSafeInteger(tabId) || tabId < 0 || !origin ||
    typeof sourceDocumentId !== 'string' || sourceDocumentId.length < 1 || sourceDocumentId.length > 256) return null
  return { tabId, origin, sourceDocumentId, invalidated: false }
}

export function invalidatePasswordCaptureFailureNoticeContext(context, tabId, observedOrigin) {
  if (context && context.tabId === tabId && observedOrigin !== context.origin) context.invalidated = true
  return context
}

export function capturePasswordCaptureFailureNoticeContextIsCurrent(context, sender) {
  return Boolean(context && !context.invalidated && sender?.frameId === 0 &&
    sender?.tab?.id === context.tabId && exactSenderOrigin(sender) === context.origin &&
    sender?.documentId === context.sourceDocumentId)
}

export function passwordCaptureOriginStopTargetMatches(tab, expectedTabId, origin) {
  if (tab?.id !== expectedTabId) return false
  return exactSenderOrigin({ url: tab.pendingUrl || tab.url, origin }) === origin
}

function validNotice(notice) {
  return notice && typeof notice.noticeId === 'string' && /^[A-Za-z0-9-]{1,128}$/u.test(notice.noticeId) &&
    Number.isSafeInteger(notice.tabId) && notice.tabId >= 0 &&
    typeof notice.origin === 'string' && exactSenderOrigin({ url: notice.origin, origin: notice.origin }) === notice.origin &&
    typeof notice.sourceDocumentId === 'string' && notice.sourceDocumentId.length > 0 && notice.sourceDocumentId.length <= 256 &&
    (notice.error === 'VAULT_NOT_BOUND' || notice.error === 'CAPTURE_QUEUE_FULL' || notice.error === 'CAPTURE_FAILED') &&
    typeof notice.appConfigured === 'boolean' && typeof notice.ready === 'boolean' && Number.isFinite(notice.expiresAt) &&
    (notice.createdAt === undefined || Number.isFinite(notice.createdAt)) &&
    (notice.sequence === undefined || (Number.isSafeInteger(notice.sequence) && notice.sequence >= 0))
}

function noticeCreatedAt(notice) {
  return Number.isFinite(notice?.createdAt) ? notice.createdAt : notice.expiresAt - FAILURE_NOTICE_TTL_MS
}

function noticeSequence(notice) {
  return Number.isSafeInteger(notice?.sequence) ? notice.sequence : 0
}

export function createPasswordCaptureFailureNotice(result, sender, noticeId, now = Date.now()) {
  const origin = exactSenderOrigin(sender)
  const tabId = sender?.tab?.id
  const sourceDocumentId = sender?.documentId
  if (!origin || sender.frameId !== 0 || !Number.isSafeInteger(tabId) || tabId < 0 ||
    typeof sourceDocumentId !== 'string' || sourceDocumentId.length < 1 || sourceDocumentId.length > 256 ||
    typeof noticeId !== 'string' || !/^[A-Za-z0-9-]{1,128}$/u.test(noticeId) ||
    !Number.isFinite(now) || (result?.error !== 'VAULT_NOT_BOUND' && result?.error !== 'CAPTURE_QUEUE_FULL' &&
      result?.error !== 'CAPTURE_FAILED') ||
    (result.error === 'VAULT_NOT_BOUND' && typeof result.appConfigured !== 'boolean')) return null
  return {
    noticeId,
    tabId,
    origin,
    sourceDocumentId,
    error: result.error,
    appConfigured: result.error === 'VAULT_NOT_BOUND' && result.appConfigured === true,
    ready: false,
    createdAt: now,
    sequence: ++nextFailureNoticeSequence,
    expiresAt: now + FAILURE_NOTICE_TTL_MS,
  }
}

export function queuePasswordCaptureFailureNotice(notices, notice, now = Date.now()) {
  const current = prunePasswordCaptureFailureNotices(notices, now)
  if (!validNotice(notice) || notice.expiresAt <= now) return current
  const next = [...current.filter(item => item.tabId !== notice.tabId), notice]
  return next.slice(-MAX_FAILURE_NOTICES)
}

export function prunePasswordCaptureFailureNotices(notices, now = Date.now()) {
  return Array.isArray(notices) ? notices.filter(item => validNotice(item) && item.expiresAt > now) : []
}

export function readPasswordCaptureFailureNotice(notices, sender, now = Date.now()) {
  const current = prunePasswordCaptureFailureNotices(notices, now)
  const tabId = sender?.tab?.id
  const origin = exactSenderOrigin(sender)
  const documentId = sender?.documentId
  if (sender?.frameId !== 0 || !Number.isSafeInteger(tabId) || tabId < 0 || !origin ||
    typeof documentId !== 'string' || documentId.length < 1 || documentId.length > 256) {
    return { notices: current, notice: null }
  }
  const pending = current.filter(item => item.tabId === tabId && item.origin === origin && item.ready)
    .reduce((latest, item) => !latest || noticeCreatedAt(item) > noticeCreatedAt(latest) ||
      (noticeCreatedAt(item) === noticeCreatedAt(latest) && noticeSequence(item) >= noticeSequence(latest)) ? item : latest, null)
  if (!pending) return { notices: current, notice: null }
  return {
    notices: current,
    notice: { noticeId: pending.noticeId, error: pending.error, appConfigured: pending.appConfigured },
  }
}

export function markPasswordCaptureFailureNoticeReady(notices, sender, noticeId, now = Date.now()) {
  const current = prunePasswordCaptureFailureNotices(notices, now)
  const tabId = sender?.tab?.id
  const origin = exactSenderOrigin(sender)
  const documentId = sender?.documentId
  if (sender?.frameId !== 0 || !Number.isSafeInteger(tabId) || tabId < 0 || !origin ||
    typeof documentId !== 'string' || documentId.length < 1 || documentId.length > 256 ||
    typeof noticeId !== 'string' || !/^[A-Za-z0-9-]{1,128}$/u.test(noticeId)) {
    return { notices: current, marked: false }
  }
  const index = current.findIndex(item => item.tabId === tabId && item.origin === origin &&
    item.sourceDocumentId === documentId && item.noticeId === noticeId && !item.ready)
  if (index < 0) return { notices: current, marked: false }
  const next = [...current]
  next[index] = { ...next[index], ready: true }
  return { notices: next, marked: true }
}

export function acknowledgePasswordCaptureFailureNotice(notices, sender, noticeId, now = Date.now()) {
  const current = prunePasswordCaptureFailureNotices(notices, now)
  const tabId = sender?.tab?.id
  const origin = exactSenderOrigin(sender)
  const documentId = sender?.documentId
  if (sender?.frameId !== 0 || !Number.isSafeInteger(tabId) || tabId < 0 || !origin ||
    typeof documentId !== 'string' || documentId.length < 1 || documentId.length > 256 ||
    typeof noticeId !== 'string' || !/^[A-Za-z0-9-]{1,128}$/u.test(noticeId)) {
    return { notices: current, acknowledged: false }
  }
  const index = current.findIndex(item => item.tabId === tabId && item.origin === origin && item.noticeId === noticeId && item.ready)
  if (index < 0) return { notices: current, acknowledged: false }
  current.splice(index, 1)
  return { notices: current, acknowledged: true }
}

export function removePasswordCaptureFailureNotice(notices, tabId, origin, noticeId, now = Date.now()) {
  const current = prunePasswordCaptureFailureNotices(notices, now)
  const index = current.findIndex(item => item.tabId === tabId && item.origin === origin && item.noticeId === noticeId)
  if (index < 0) return { notices: current, removed: false }
  current.splice(index, 1)
  return { notices: current, removed: true }
}

export function discardPasswordCaptureFailureNoticesForTabAtOrigin(notices, tabId, origin, now = Date.now()) {
  const current = prunePasswordCaptureFailureNotices(notices, now)
  return current.filter(item => item.tabId !== tabId || item.origin === origin)
}

export function discardPasswordCaptureFailureNoticesForOrigins(notices, origins, now = Date.now()) {
  const revoked = new Set(Array.isArray(origins) ? origins : [])
  return prunePasswordCaptureFailureNotices(notices, now).filter(item => !revoked.has(item.origin))
}

export function discardPasswordCaptureFailureNoticesBefore(notices, tabId, origin, createdAt, noticeId, sequence = 0, now = Date.now()) {
  return prunePasswordCaptureFailureNotices(notices, now).filter(item => item.tabId !== tabId || item.origin !== origin ||
    (item.noticeId !== noticeId && (noticeCreatedAt(item) > createdAt ||
      (noticeCreatedAt(item) === createdAt && noticeSequence(item) > sequence))))
}

export function createPasswordCaptureFailureNoticeMemory() {
  let notices = []
  return Object.freeze({
    queue(notice, now = Date.now()) {
      notices = queuePasswordCaptureFailureNotice(notices, notice, now)
      return notices.some(item => item.noticeId === notice?.noticeId)
    },
    markReady(sender, noticeId, now = Date.now()) {
      const result = markPasswordCaptureFailureNoticeReady(notices, sender, noticeId, now)
      notices = result.notices
      return result.marked
    },
    read(sender, now = Date.now()) {
      const result = readPasswordCaptureFailureNotice(notices, sender, now)
      notices = result.notices
      return result
    },
    get(noticeId, now = Date.now()) {
      const current = prunePasswordCaptureFailureNotices(notices, now)
      notices = current
      const notice = current.find(item => item.noticeId === noticeId)
      return notice ? { ...notice } : null
    },
    canAcknowledge(sender, noticeId, now = Date.now()) {
      return acknowledgePasswordCaptureFailureNotice(notices, sender, noticeId, now).acknowledged
    },
    acknowledge(sender, noticeId, now = Date.now()) {
      const result = acknowledgePasswordCaptureFailureNotice(notices, sender, noticeId, now)
      notices = result.notices
      return result.acknowledged
    },
    remove(noticeId, now = Date.now()) {
      const current = prunePasswordCaptureFailureNotices(notices, now)
      const notice = current.find(item => item.noticeId === noticeId)
      notices = notice
        ? removePasswordCaptureFailureNotice(current, notice.tabId, notice.origin, noticeId, now).notices
        : current
      return Boolean(notice)
    },
    discardTabAtOrigin(tabId, origin, now = Date.now()) {
      notices = discardPasswordCaptureFailureNoticesForTabAtOrigin(notices, tabId, origin, now)
    },
    discardOrigins(origins, now = Date.now()) {
      notices = discardPasswordCaptureFailureNoticesForOrigins(notices, origins, now)
    },
    discardTab(tabId, now = Date.now()) {
      notices = prunePasswordCaptureFailureNotices(notices, now).filter(item => item.tabId !== tabId)
    },
    clearExpired(now = Date.now()) {
      notices = prunePasswordCaptureFailureNotices(notices, now)
    },
  })
}

export function createPasswordCaptureOriginInvalidationMemory() {
  const tracked = new Map()
  const invalidated = new Set()
  const prune = (now) => {
    for (const [id, item] of tracked) {
      if (item.expiresAt <= now) {
        tracked.delete(id)
        invalidated.delete(id)
      }
    }
  }
  const track = (item, now = Date.now()) => {
    prune(now)
    const id = item?.id ?? item?.noticeId
    if (!item || typeof id !== 'string' || !id || id.length > 128 ||
      !Number.isSafeInteger(item.tabId) || item.tabId < 0 || !Number.isFinite(item.expiresAt) || item.expiresAt <= now ||
      typeof item.origin !== 'string' || exactSenderOrigin({ url: item.origin, origin: item.origin }) !== item.origin) return false
    tracked.set(id, { id, tabId: item.tabId, origin: item.origin, expiresAt: item.expiresAt })
    return true
  }
  return Object.freeze({
    track,
    invalidateTabLeavingOrigin(tabId, currentOrigin, storedItems = [], now = Date.now()) {
      prune(now)
      const leaving = item => item.tabId === tabId && item.origin !== currentOrigin
      let added = 0
      for (const item of [...tracked.values(), ...(Array.isArray(storedItems) ? storedItems : [])]) {
        const id = item?.id ?? item?.noticeId
        if (!item || typeof id !== 'string' || !Number.isSafeInteger(item.tabId) ||
          typeof item.origin !== 'string' || !Number.isFinite(item.expiresAt) || item.expiresAt <= now || !leaving(item)) continue
        if (!track({ ...item, id }, now)) continue
        if (!invalidated.has(id)) added += 1
        invalidated.add(id)
      }
      return added
    },
    isInvalidated(id, now = Date.now()) {
      prune(now)
      return typeof id === 'string' && invalidated.has(id)
    },
    invalidatedItems(now = Date.now()) {
      prune(now)
      return [...invalidated].map(id => tracked.get(id)).filter(Boolean).map(item => ({ ...item }))
    },
    invalidatedItemsForTab(tabId, now = Date.now()) {
      return this.invalidatedItems(now).filter(item => item.tabId === tabId)
    },
    restoreInvalidatedItems(items, now = Date.now()) {
      prune(now)
      let restored = 0
      for (const item of Array.isArray(items) ? items : []) {
        const id = item?.id ?? item?.noticeId
        if (!track({ ...item, id }, now)) continue
        if (!invalidated.has(id)) restored += 1
        invalidated.add(id)
      }
      return restored
    },
  })
}
