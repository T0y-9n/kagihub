// Run in an isolated browser origin with the module's run() and public put().
// Only the transaction-success listener is instrumented, using a real IDBRequest.
export async function checkAbortableWrites(run, store) {
  const results = []
  for (const mode of ['before-open', 'request-success', 'normal', 'after-complete']) {
    const controller = new AbortController()
    const id = crypto.randomUUID()
    const record = { spaceId: id, revision: 1 }
    if (mode === 'before-open') controller.abort()
    let outcome = 'resolved'
    try {
      if (mode === 'request-success') {
        await run('readwrite', objectStore => {
          const request = objectStore.put(record)
          request.addEventListener('success', () => controller.abort(), { once: true })
          return request
        }, controller.signal)
      } else {
        await store.put(record, controller.signal)
      }
    } catch (error) {
      outcome = error.name
    }
    if (mode === 'after-complete') controller.abort()
    const found = Boolean(await store.get(id))
    const shouldAbort = mode === 'before-open' || mode === 'request-success'
    results.push({ mode, outcome, found, passed: outcome === (shouldAbort ? 'AbortError' : 'resolved') && found === !shouldAbort })
  }
  return results
}
