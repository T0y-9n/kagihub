import { t } from '../i18n'
import type { BrokerStatus } from '../desktop/brokerStatus'

// The sentence for the band that tells why Code:Rei and the other apps cannot reach Key-Vault.
// Only a named holder of the port is reported; the desktop takes the port by itself when it is freed.
export function brokerBlockedMessage(status: BrokerStatus | null): string | null {
  if (!status || status.owned || !status.blocker) return null
  const { pid, exe } = status.blocker
  const holder = exe ? t('{exe}・PID {pid}', { exe, pid }) : `PID ${pid}`
  return t('別のアプリ（{holder}）が鍵ハブの接続口を使っているため、ほかのアプリとつながれません。そのアプリを終えると、自動でつながります。', { holder })
}

export function BrokerPortBanner({ status }: { status: BrokerStatus | null }) {
  const message = brokerBlockedMessage(status)
  if (!message) return null
  return <div className="signing-error-banner">
    <span role="alert">{message}</span>
  </div>
}
