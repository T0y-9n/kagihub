const REQUEST_EVENT = 'key-vault-passkey-request'
const RESPONSE_EVENT = 'key-vault-passkey-response'

window.addEventListener(REQUEST_EVENT, event => {
  const detail = event instanceof CustomEvent ? event.detail : null
  if (!detail || typeof detail.id !== 'string' || !detail.request || typeof detail.request !== 'object') return
  void chrome.runtime.sendMessage({ type: 'KV_PASSKEY_REQUEST', request: detail.request })
    .then(result => window.dispatchEvent(new CustomEvent(RESPONSE_EVENT, { detail: { id: detail.id, result } })))
    .catch(() => window.dispatchEvent(new CustomEvent(RESPONSE_EVENT, { detail: { id: detail.id, result: { status: 'fallback' } } })))
})
