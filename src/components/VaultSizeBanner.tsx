import { t } from '../i18n'
import { formatBytes } from '../i18n/formatBytes'
import type { VaultSizeWarning } from '../sync/vaultSync'

/** Tells the person that a Vault nearly fills the sync server, or no longer fits, and leads to where it gets smaller. */
export function VaultSizeBanner({ warning, onOpenHistory, onClose }: {
  warning: VaultSizeWarning
  onOpenHistory: () => void
  onClose: () => void
}) {
  const space = warning.space === 'personal' ? t('個人') : t('共有')
  return <div className={warning.blocked ? 'signing-error-banner' : 'signing-error-banner is-pending'}>
    <span role={warning.blocked ? 'alert' : 'status'}>{warning.blocked
      ? t('「{space}」の金庫が大きすぎて、同期できません。変更はこの端末に保存されていますが、ほかの端末には届きません。項目の履歴で残す数を減らして整理するか、使わない添付を消してください。', { space })
      : t('「{space}」の金庫が、同期できる大きさの上限に近づいています（{used} / {limit}）。上限を超えると同期が止まります。項目の履歴で残す数を減らして整理するか、使わない添付を消してください。',
        { space, used: formatBytes(warning.used), limit: formatBytes(warning.limit ?? warning.used) })}</span>
    <button type="button" onClick={onOpenHistory}>{t('項目の履歴を開く')}</button>
    {!warning.blocked && <button type="button" onClick={onClose}>{t('閉じる')}</button>}
  </div>
}
