/**
 * **Only the kernel hands these out, nothing reaches the model, and another task cannot use them.**
 *
 * Only throwaway values are used. No real credentials or production vault are touched.
 */
import { describe, expect, it } from 'vitest'
import {
  CredentialCapability,
  createKernelAuthority,
  payloadLeaksSecret,
  type CapabilityBinding,
} from './capability'

const SECRET = 'throwaway-secret-value-9f2b'

function binding(overrides: Partial<CapabilityBinding> = {}): CapabilityBinding {
  return {
    taskId: 'task-1',
    intentId: 'intent-1',
    purpose: 'site_login',
    realm: 'shared',
    ...overrides,
  }
}

function issued(overrides: Partial<CapabilityBinding> = {}, maxUses = 1): CredentialCapability {
  return CredentialCapability.issue(createKernelAuthority(), SECRET, binding(overrides), maxUses)
}

describe('A23a 配れるのは kernel だけ', () => {
  /**
   * A caller without the brand cannot create one. **It is not rejected by an `if`: the brand type is
   * not exported**, so a genuine one cannot be made from outside.
   */
  it('印の無い呼び手は capability を作れない', () => {
    const notAuthority = {} as never
    expect(() => CredentialCapability.issue(notAuthority, SECRET, binding(), 1)).toThrow(
      'NOT_KERNEL',
    )
  })

  it('使える回数は 1 以上の整数でなければならない', () => {
    const kernel = createKernelAuthority()
    for (const bad of [0, -1, 1.5]) {
      expect(() => CredentialCapability.issue(kernel, SECRET, binding(), bad)).toThrow(
        'MAX_USES_INVALID',
      )
    }
  })

  it('kernel が作った持ち物は、adapter の中でだけ値になる', async () => {
    const capability = issued()
    let seenInsideAdapter: string | null = null
    const outcome = await capability.useInAdapter('task-1', 'intent-1', (secret) => {
      seenInsideAdapter = secret
      return 'ok'
    })
    expect(outcome).toEqual({ result: 'ok' })
    expect(seenInsideAdapter).toBe(SECRET)
  })
})

describe('A23b model へ渡るものに、値も持ち物も出ない', () => {
  /** Even if the capability itself is mixed into a payload, **only a mask comes out.** */
  it('capability を payload に入れても中身が出ない', () => {
    const capability = issued()
    const payload = { tool: 'site_login', capability, note: '使ってよい' }
    expect(payloadLeaksSecret(payload, [SECRET])).toBe(false)
    expect(JSON.stringify(payload)).toContain('[credential-capability]')
    expect(String(capability)).toBe('[credential-capability]')
  })

  /** Found even when buried deep in nested data. **A miss would defeat the purpose.** */
  it('秘密が入れ子の奥にあれば、渡す前に見つかる', () => {
    expect(payloadLeaksSecret({ a: { b: [{ c: SECRET }] } }, [SECRET])).toBe(true)
    expect(payloadLeaksSecret({ a: { b: [{ c: 'ほかの値' }] } }, [SECRET])).toBe(false)
  })

  /**
 * The value does not appear in the return value after use either. **Only the adapter's result is
 * returned.**
 */
  it('使った結果に値が混ざらない', async () => {
    const capability = issued()
    const outcome = await capability.useInAdapter('task-1', 'intent-1', () => ({ status: 200 }))
    expect(payloadLeaksSecret(outcome, [SECRET])).toBe(false)
  })
})

describe('A23c 同じ intent でも、task が違えば使えない', () => {
  it('別の task からは使えない', async () => {
    const capability = issued()
    const outcome = await capability.useInAdapter('task-2', 'intent-1', () => 'ok')
    expect(outcome).toEqual({ refused: 'WRONG_TASK' })
  })

  it('別の intent からも使えない', async () => {
    const capability = issued()
    const outcome = await capability.useInAdapter('task-1', 'intent-2', () => 'ok')
    expect(outcome).toEqual({ refused: 'WRONG_INTENT' })
  })

  /** On refusal the **adapter is not called.** Calling it would make the refusal meaningless. */
  it('断ったときは adapter が走らない', async () => {
    const capability = issued()
    let ran = false
    await capability.useInAdapter('task-2', 'intent-1', () => {
      ran = true
      return 'ok'
    })
    expect(ran).toBe(false)
    // A refusal does not consume a use: the right task can still use it
    expect(capability.usable).toBe(true)
  })

  it('回数を使い切ったら、正しい task でも使えない', async () => {
    const capability = issued({}, 1)
    await capability.useInAdapter('task-1', 'intent-1', () => 'ok')
    const second = await capability.useInAdapter('task-1', 'intent-1', () => 'ok')
    expect(second).toEqual({ refused: 'EXHAUSTED' })
  })

  /** Closed when the task ends. **Once closed it does not reopen.** */
  it('閉じた後は、正しい task でも使えない', async () => {
    const capability = issued({}, 5)
    capability.close()
    expect(capability.usable).toBe(false)
    const outcome = await capability.useInAdapter('task-1', 'intent-1', () => 'ok')
    expect(outcome).toEqual({ refused: 'CLOSED' })
  })
})
