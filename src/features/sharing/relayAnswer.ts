import { t } from '../../i18n/translate.ts'

const ID = /^[A-Za-z0-9_-]{22}$/u
const TOKEN = /^[A-Za-z0-9_-]{43}$/u

/** What the relay hands out for a new link or card box. It goes into addresses and records, so its form is checked first. */
export async function readRelayTicket(response: Response, tokenName: 'revokeToken' | 'ownerToken'): Promise<{ id: string; token: string; expiresAt: string }> {
  let value: unknown
  try { value = await response.json() } catch { value = null }
  const { id, expiresAt, [tokenName]: token } = (value && typeof value === 'object' ? value : {}) as Record<string, unknown>
  if (typeof id !== 'string' || !ID.test(id) || typeof token !== 'string' || !TOKEN.test(token)
    || typeof expiresAt !== 'string' || !Number.isFinite(Date.parse(expiresAt))) {
    throw new Error(t('共有リンクの置き場から思わぬ答えが返りました。置き場の URL を確かめてください。'))
  }
  return { id, token, expiresAt }
}
