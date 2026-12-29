const baseUrlInput = process.env.KV_VERIFY_BASE_URL
const token = process.env.KV_VERIFY_TOKEN

if (!baseUrlInput || !token) {
  console.error('Set KV_VERIFY_BASE_URL and KV_VERIFY_TOKEN. KV_VERIFY_BASE_URL と KV_VERIFY_TOKEN を設定してください。')
  process.exit(2)
}

const baseUrl = new URL(baseUrlInput)
if (baseUrl.protocol !== 'https:' && !['localhost', '127.0.0.1', '[::1]'].includes(baseUrl.hostname)) {
  console.error('Checking a remote API needs an HTTPS URL. 本番APIの検証にはHTTPS URLが必要です。')
  process.exit(2)
}
if (baseUrl.username || baseUrl.password || baseUrl.search || baseUrl.hash) {
  console.error('The URL must not contain credentials, a query or a fragment. 検証URLに認証情報、クエリ、フラグメントを含めないでください。')
  process.exit(2)
}
if (token.length < 32) {
  console.error('The device token is too short. 端末トークンが短すぎます。')
  process.exit(2)
}

const root = baseUrl.href.replace(/\/$/u, '')
const request = async (path, init = {}) => {
  const response = await fetch(`${root}${path}`, {
    ...init,
    headers: {
      Accept: 'application/json',
      Authorization: `Bearer ${token}`,
      ...init.headers,
    },
    redirect: 'error',
  })
  if (!response.ok) throw new Error(`${init.method ?? 'GET'} ${path}: HTTP ${response.status}`)
  return response
}

const health = await request('/api/v1/health').then((response) => response.json())
if (health.status !== 'ok') throw new Error('The health answer is not compatible. health応答が互換ではありません。')

const meta = await request('/api/v1/meta').then((response) => response.json())
if (meta.apiVersion !== 1 || !meta.compatibleClientVersions?.includes(1)) {
  throw new Error('The meta answer is not compatible with client v1. meta応答がクライアントv1と互換ではありません。')
}

const list = await request('/api/v1/spaces').then((response) => response.json())
if (!Array.isArray(list.spaces)) throw new Error('The Space list has an unexpected form. Space一覧の形式が正しくありません。')

for (const item of list.spaces) {
  if (typeof item?.id !== 'string' || !Number.isSafeInteger(item.revision) || item.revision < 1) {
    throw new Error('The Space list contains invalid metadata. Space一覧に不正なメタデータがあります。')
  }
  const path = `/api/v1/spaces/${encodeURIComponent(item.id)}`
  const head = await request(path, { method: 'HEAD' })
  const headRevision = Number(head.headers.get('x-key-vault-revision') ?? head.headers.get('etag')?.replace(/\D/gu, ''))
  if (headRevision !== item.revision) throw new Error(`The HEAD revision of Space ${item.id} does not match. Space ${item.id} のHEAD revisionが一致しません。`)

  const pulled = await request(path).then((response) => response.json())
  if (pulled.revision !== item.revision || pulled.payloadHash !== item.payloadHash) {
    throw new Error(`The GET metadata of Space ${item.id} does not match the list. Space ${item.id} のGETメタデータが一覧と一致しません。`)
  }
  if (pulled.envelope?.spaceId !== item.id || pulled.envelope?.payloadHash !== item.payloadHash) {
    throw new Error(`The encrypted envelope of Space ${item.id} is inconsistent. Space ${item.id} の暗号Envelopeが不整合です。`)
  }
}

console.log(JSON.stringify({
  status: 'ok',
  apiVersion: meta.apiVersion,
  spacesVerified: list.spaces.length,
}, null, 2))
