import { TriangleAlert } from 'lucide-react'
import { useState } from 'react'
import { sentenceGap, t } from '../i18n'
import type { StaffKeyRotationResult } from '../sync/vaultSync'

type WaitingDevice = NonNullable<StaffKeyRotationResult['pendingRecipientDevices']>[number]

/** Why the shared keys are not replaced yet, and the owner's way on when a device never registers its key. */
export function StaffRotationPending({ notice, devices, nameOf, busy, onLeaveOut }: {
  notice: string
  devices: readonly WaitingDevice[]
  nameOf: (userId: string) => string | undefined
  busy: boolean
  onLeaveOut: (deviceIds: string[]) => void
}) {
  // Remembers which list was confirmed, so a tick never carries over to a device that appeared later.
  const [confirmedFor, setConfirmedFor] = useState('')
  const shown = devices.map(device => device.deviceId).sort().join()
  const confirmed = shown !== '' && confirmedFor === shown
  return <div className="staff-rotation-pending">
    <TriangleAlert size={18} aria-hidden="true" />
    <div>
      <p>{notice}{sentenceGap()}{t('その間、この共有への書き込みは止まります。')}</p>
      {devices.length > 0 && <>
        <p>{t('鍵が未登録の端末:')}</p>
        <ul>{devices.map(device => {
          const name = device.deviceName?.trim() || t('名前のない端末')
          return <li key={device.deviceId}>{t('{name}（{detail}）', { name, detail: nameOf(device.userId) ?? device.deviceId.slice(0, 8) })}</li>
        })}</ul>
        <p>{t('もう使っていない端末なら、外して進められます。外した端末では、共有の金庫の新しい内容を開けません。また使う時は、端末を追加し直してください。')}</p>
        <label className="confirmation-check"><input type="checkbox" checked={confirmed} disabled={busy}
          onChange={event => setConfirmedFor(event.target.checked ? shown : '')} /><span>{t('上の端末をすべて外してよいことを確かめました')}</span></label>
        <button type="button" className="secondary wide" disabled={busy || !confirmed}
          onClick={() => onLeaveOut(devices.map(device => device.deviceId))}>{t('この端末を外して進める')}</button>
      </>}
    </div>
  </div>
}
