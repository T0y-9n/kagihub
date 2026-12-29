import { describe, expect, it } from 'vitest'
import { canApplyCaptureSpaceSnapshot } from './passwordCaptureReview'

describe('保存候補の競合後のSpace反映', () => {
  it('同じ版番号でも暗号化内容が変わった最新版を反映できる', () => {
    const base = { revision: 4, envelope: { ciphertext: 'base' } }
    const latest = { revision: 4, envelope: { ciphertext: 'current' } }
    expect(canApplyCaptureSpaceSnapshot(base, base, latest)).toBe(true)
  })

  it('画面側が別の更新を受け取った後は古い読直し結果で上書きしない', () => {
    const base = { revision: 4, envelope: { ciphertext: 'base' } }
    const current = { revision: 5, envelope: { ciphertext: 'newer' } }
    const latest = { revision: 4, envelope: { ciphertext: 'other' } }
    expect(canApplyCaptureSpaceSnapshot(base, current, latest)).toBe(false)
  })
})
