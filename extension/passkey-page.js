(() => {
  const credentials = navigator.credentials
  if (!credentials || typeof credentials.create !== 'function' || typeof credentials.get !== 'function') return
  const originalCreate = credentials.create.bind(credentials)
  const originalGet = credentials.get.bind(credentials)
  const pending = new Map()
  const encode = value => {
    const bytes = value instanceof Uint8Array ? value : new Uint8Array(value.buffer ?? value, value.byteOffset ?? 0, value.byteLength)
    let binary = ''
    for (const byte of bytes) binary += String.fromCharCode(byte)
    return btoa(binary).replace(/\+/gu, '-').replace(/\//gu, '_').replace(/=+$/gu, '')
  }
  const decode = value => {
    const padded = value.replace(/-/gu, '+').replace(/_/gu, '/') + '='.repeat((4 - value.length % 4) % 4)
    const binary = atob(padded)
    return Uint8Array.from(binary, character => character.charCodeAt(0)).buffer
  }
  const request = (kind, options) => {
    const publicKey = options?.publicKey
    if (!publicKey?.challenge) throw new TypeError('invalid publicKey request')
    const rpId = kind === 'create' ? publicKey.rp?.id || location.hostname : publicKey.rpId || location.hostname
    const common = {
      type: `passkey.${kind}`, origin: location.origin, rp_id: rpId, challenge: encode(publicKey.challenge),
      user_verification: (kind === 'create' ? publicKey.authenticatorSelection?.userVerification : publicKey.userVerification) === 'required',
    }
    if (kind === 'create') {
      if (!publicKey.user?.id || !publicKey.pubKeyCredParams?.some(item => item.type === 'public-key' && item.alg === -7)) throw new TypeError('unsupported publicKey creation request')
      return { ...common, username: String(publicKey.user.name ?? publicKey.user.displayName ?? ''), user_handle: encode(publicKey.user.id) }
    }
    return { ...common, allow_credentials: (publicKey.allowCredentials ?? []).filter(item => item.type === 'public-key' && item.id).map(item => encode(item.id)) }
  }
  // The vault is told only the site, the challenge and the allowed keys. A request that relies on anything
  // else belongs to the browser, which also reports a wrong rpId and a cancelled request the standard way.
  const leaveToBrowser = (kind, options, hostname) => {
    // A page asks with mediation 'conditional' as it opens, to list passkeys in the username
    // autofill; the user has not chosen to sign in yet. Leave it to the browser (Windows lists
    // Key-Vault there itself) so Key-Vault only asks when the user presses sign-in.
    if (options.mediation === 'conditional' || options.signal?.aborted) return true
    const publicKey = options.publicKey
    const rpId = (kind === 'create' ? publicKey.rp?.id : publicKey.rpId) || hostname
    if (rpId !== hostname && !(rpId.includes('.') && hostname.endsWith(`.${rpId}`))) return true
    // These need no answer from a passkey made here: credProps only reports, appid is for older security keys.
    if (Object.keys(publicKey.extensions ?? {}).some(name => !['credProps', 'appid', 'appidExclude'].includes(name))) return true
    return kind === 'create' && (publicKey.excludeCredentials?.length > 0 || publicKey.attestation === 'enterprise'
      || publicKey.authenticatorSelection?.authenticatorAttachment === 'cross-platform')
  }
  const own = (target, values) => Object.defineProperties(target, Object.fromEntries(Object.entries(values).map(([key, value]) => [key, { value, enumerable: true }])))
  const credential = (kind, wire) => {
    const responsePrototype = kind === 'create' ? globalThis.AuthenticatorAttestationResponse?.prototype : globalThis.AuthenticatorAssertionResponse?.prototype
    const response = own(responsePrototype ? Object.create(responsePrototype) : {}, kind === 'create'
      ? { clientDataJSON: decode(wire.response.clientDataJSON), attestationObject: decode(wire.response.attestationObject), getTransports: () => [...(wire.response.transports ?? [])] }
      : { clientDataJSON: decode(wire.response.clientDataJSON), authenticatorData: decode(wire.response.authenticatorData), signature: decode(wire.response.signature), userHandle: wire.response.userHandle ? decode(wire.response.userHandle) : null })
    const target = globalThis.PublicKeyCredential?.prototype ? Object.create(globalThis.PublicKeyCredential.prototype) : {}
    return own(target, {
      id: wire.id, rawId: decode(wire.rawId), type: 'public-key', authenticatorAttachment: wire.authenticatorAttachment ?? 'platform', response,
      getClientExtensionResults: () => ({ ...(wire.clientExtensionResults ?? {}) }),
      toJSON: () => structuredClone(wire),
    })
  }
  const invoke = async (kind, options, fallback) => {
    if (!options?.publicKey) return fallback(options)
    let wire
    try {
      if (leaveToBrowser(kind, options, location.hostname)) return fallback(options)
      wire = request(kind, options)
    } catch { return fallback(options) }
    const id = crypto.randomUUID()
    const signal = options.signal
    const result = await new Promise((resolve, reject) => {
      const cancel = () => { clearTimeout(timer); pending.delete(id); reject(signal.reason) }
      const settle = value => { clearTimeout(timer); signal?.removeEventListener('abort', cancel); resolve(value) }
      const timer = setTimeout(() => { pending.delete(id); settle({ status: 'fallback' }) }, 125_000)
      pending.set(id, settle)
      signal?.addEventListener('abort', cancel, { once: true })
      window.dispatchEvent(new CustomEvent('key-vault-passkey-request', { detail: { id, request: wire } }))
    })
    return result?.status === 'ok' && result.response ? credential(kind, result.response) : fallback(options)
  }
  window.addEventListener('key-vault-passkey-response', event => {
    const detail = event instanceof CustomEvent ? event.detail : null
    const settle = detail && typeof detail.id === 'string' ? pending.get(detail.id) : undefined
    if (!settle) return
    pending.delete(detail.id)
    settle(detail.result)
  })
  try {
    Object.defineProperty(credentials, 'create', { configurable: true, value: options => invoke('create', options, originalCreate) })
    Object.defineProperty(credentials, 'get', { configurable: true, value: options => invoke('get', options, originalGet) })
  } catch { /* The browser keeps its own authenticator when the methods cannot be wrapped. */ }
})()
