import { t } from '../i18n'

/** The URL constructor's own message is English and says nothing a person can act on. */
export function parseSyncUrl(value: string): URL {
  try {
    return new URL(value.trim())
  } catch {
    throw new Error(t('同期URLが正しくありません。'))
  }
}
