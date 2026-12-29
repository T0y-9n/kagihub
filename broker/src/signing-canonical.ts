interface CanonicalSigningFields {
  ipc_schema_version: number
  request_id: string
  client_id: string
  key_id: string
  nonce: string
  issued_at_unix_ms: number
  expires_at_unix_ms: number
  method: string
  path: string
  kernel_instance_id: string
  kernel_generation: number
  body_sha256: string
}

const encoder = new TextEncoder()
const DOMAIN = encoder.encode('code-rei-ipc-request-v1\0')

// Keep this framing aligned with rei-ipc::SignedRequestEnvelope::canonical_signing_bytes.
export function canonicalSigningBytes(request: CanonicalSigningFields): Uint8Array {
  const chunks: Uint8Array[] = [DOMAIN]
  const appendUint32 = (value: number) => {
    const bytes = new Uint8Array(4)
    new DataView(bytes.buffer).setUint32(0, value)
    chunks.push(bytes)
  }
  const appendUint64 = (value: number) => {
    const bytes = new Uint8Array(8)
    new DataView(bytes.buffer).setBigUint64(0, BigInt(value))
    chunks.push(bytes)
  }
  const appendText = (value: string) => {
    const bytes = encoder.encode(value)
    appendUint32(bytes.length)
    chunks.push(bytes)
  }

  appendUint32(request.ipc_schema_version)
  for (const value of [request.request_id, request.client_id, request.key_id, request.nonce]) appendText(value)
  appendUint64(request.issued_at_unix_ms)
  appendUint64(request.expires_at_unix_ms)
  for (const value of [request.method, request.path, request.kernel_instance_id]) appendText(value)
  appendUint64(request.kernel_generation)
  appendText(request.body_sha256)

  const bytes = new Uint8Array(chunks.reduce((length, chunk) => length + chunk.length, 0))
  let offset = 0
  for (const chunk of chunks) {
    bytes.set(chunk, offset)
    offset += chunk.length
  }
  return bytes
}
