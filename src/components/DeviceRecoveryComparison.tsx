import { t } from '../i18n'

export function DeviceRecoveryComparison({ deviceName, code }: { deviceName: string; code: string }) {
  return <dl className="device-recovery-comparison">
    <dt>{t('端末名')}</dt>
    <dd>{deviceName}</dd>
    <dt>{t('照合番号')}</dt>
    <dd><strong>{code.slice(0, 3)} {code.slice(3)}</strong></dd>
  </dl>
}
