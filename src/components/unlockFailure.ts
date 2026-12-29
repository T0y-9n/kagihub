import { t } from '../i18n'
import { LocalVaultMissingError } from '../storage/vaultPersistence'

/**
 * A person told that the right passphrase is wrong starts recovery for nothing, so storage trouble gets its own words.
 * Web Crypto reports a failed decryption as OperationError; every other DOMException here comes from IndexedDB.
 */
export function unlockFailureText(caught: unknown): string {
  const storage = caught instanceof LocalVaultMissingError || (caught instanceof DOMException && caught.name !== 'OperationError')
  return storage
    ? t('この端末の金庫を読み込めませんでした。アプリを開き直しても続く場合は、バックアップから復元してください。')
    : t('パスフレーズまたは key ファイルが正しくありません。')
}
