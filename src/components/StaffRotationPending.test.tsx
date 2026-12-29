import { renderToStaticMarkup } from 'react-dom/server'
import { expect, it } from 'vitest'
import { StaffRotationPending } from './StaffRotationPending'

const devices = [
  { deviceId: crypto.randomUUID(), userId: crypto.randomUUID(), deviceName: '受付のノートPC' },
  { deviceId: crypto.randomUUID(), userId: crypto.randomUUID() },
]
const render = (props: Partial<Parameters<typeof StaffRotationPending>[0]> = {}) => renderToStaticMarkup(
  <StaffRotationPending notice="待っています。" devices={devices} nameOf={id => id === devices[0]!.userId ? '試験 太郎' : undefined}
    busy={false} onLeaveOut={() => undefined} {...props} />)

it('names every device that holds the shared key back, and asks before leaving any out', () => {
  const html = render()
  expect(html).toContain('受付のノートPC（試験 太郎）')
  expect(html).toContain(`名前のない端末（${devices[1]!.deviceId.slice(0, 8)}）`)
  expect(html).toContain('type="checkbox"')
  // Nothing is left out until the owner ticks the box.
  expect(html).toMatch(/<button[^>]*disabled=""[^>]*>この端末を外して進める/)
})

it('offers no way to leave out a device when none is waiting', () => {
  const html = render({ devices: [] })
  expect(html).toContain('待っています。')
  expect(html).not.toContain('外して進める')
})
