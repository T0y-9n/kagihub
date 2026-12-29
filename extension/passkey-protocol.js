const encode = value => {
  const bytes = value instanceof Uint8Array ? value : new Uint8Array(value)
  let binary = ''
  for (const byte of bytes) binary += String.fromCharCode(byte)
  return btoa(binary).replace(/\+/gu, '-').replace(/\//gu, '_').replace(/=+$/gu, '')
}

const decode = value => {
  if (typeof value !== 'string' || !/^[A-Za-z0-9_-]+$/u.test(value)) throw new TypeError('invalid base64url')
  const padded = value.replace(/-/gu, '+').replace(/_/gu, '/') + '='.repeat((4 - value.length % 4) % 4)
  const binary = atob(padded)
  return Uint8Array.from(binary, character => character.charCodeAt(0)).buffer
}

export function requestFromPublicKey(kind, options, origin) {
  if (!options || typeof options !== 'object' || !(options.challenge instanceof ArrayBuffer || ArrayBuffer.isView(options.challenge))) {
    throw new TypeError('invalid publicKey request')
  }
  const hostname = new URL(origin).hostname
  const rpId = kind === 'create' ? options.rp?.id || hostname : options.rpId || hostname
  const common = {
    type: kind === 'create' ? 'passkey.create' : 'passkey.get',
    origin,
    rp_id: rpId,
    challenge: encode(options.challenge),
    user_verification: (kind === 'create' ? options.authenticatorSelection?.userVerification : options.userVerification) === 'required',
  }
  if (kind === 'create') {
    if (!options.user || !(options.user.id instanceof ArrayBuffer || ArrayBuffer.isView(options.user.id)) ||
      !Array.isArray(options.pubKeyCredParams) || !options.pubKeyCredParams.some(item => item?.type === 'public-key' && item.alg === -7)) {
      throw new TypeError('unsupported publicKey creation request')
    }
    return { ...common, username: String(options.user.name ?? options.user.displayName ?? ''), user_handle: encode(options.user.id) }
  }
  return {
    ...common,
    allow_credentials: Array.isArray(options.allowCredentials)
      ? options.allowCredentials.filter(item => item?.type === 'public-key' && (item.id instanceof ArrayBuffer || ArrayBuffer.isView(item.id)))
        .map(item => encode(item.id))
      : [],
  }
}

export function credentialFromWire(kind, wire) {
  if (!wire || wire.type !== 'public-key' || typeof wire.id !== 'string' || !wire.response) throw new TypeError('invalid WebAuthn response')
  const response = kind === 'create'
    ? {
        clientDataJSON: decode(wire.response.clientDataJSON),
        attestationObject: decode(wire.response.attestationObject),
        getTransports: () => Array.isArray(wire.response.transports) ? [...wire.response.transports] : [],
      }
    : {
        clientDataJSON: decode(wire.response.clientDataJSON),
        authenticatorData: decode(wire.response.authenticatorData),
        signature: decode(wire.response.signature),
        userHandle: wire.response.userHandle ? decode(wire.response.userHandle) : null,
      }
  return {
    id: wire.id,
    rawId: decode(wire.rawId),
    type: 'public-key',
    authenticatorAttachment: wire.authenticatorAttachment ?? 'platform',
    response,
    getClientExtensionResults: () => ({ ...(wire.clientExtensionResults ?? {}) }),
    toJSON: () => structuredClone(wire),
  }
}
