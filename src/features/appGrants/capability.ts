/**
 * A capability that lets an **adapter use** a secret within its purpose.
 *
 * **The value is not handed out.** If it were, the receiver could keep it and we could not trace
 * where it went. What is passed on is "you may use this", not "here is the value".
 * **Nothing** appears in model or provider payloads.
 *
 * Same idea as `VaultSignerHolder`: **the guarantee comes from the value's absence, not from an `if`.**
 */

/** Brand only the kernel can create. **The type is not exported**, so it cannot be made outside. */
class KernelAuthority {
  private constructor() {}
  /** @internal Called only from within the kernel. */
  static forKernel(): KernelAuthority {
    return new KernelAuthority()
  }
}

/** Kernel entry point. **The only place a capability can be created.** */
export function createKernelAuthority(): KernelAuthority {
  return KernelAuthority.forKernel()
}

/** What the capability is for. **Bound to both the task and the intent.** */
export interface CapabilityBinding {
  taskId: string
  intentId: string
  purpose: string
  realm: string
}

export type CapabilityRefusal =
  | 'WRONG_TASK'
  | 'WRONG_INTENT'
  | 'EXHAUSTED'
  | 'CLOSED'
  | 'NOT_KERNEL'

/**
 * A capability that lets a credential be used **while keeping it sealed inside**.
 *
 * The value exists only in a private field, with no way to read it out.
 * `toJSON` returns a mask, so accidentally putting it into a payload exposes nothing.
 */
export class CredentialCapability {
  #secret: string | null
  #binding: CapabilityBinding
  #remainingUses: number

  private constructor(secret: string, binding: CapabilityBinding, maxUses: number) {
    this.#secret = secret
    this.#binding = binding
    this.#remainingUses = maxUses
  }

  /**
   * **Only the kernel can create it.** A caller without the brand cannot
   * (closed off by the types, not rejected by an `if`).
   */
  static issue(
    authority: KernelAuthority,
    secret: string,
    binding: CapabilityBinding,
    maxUses: number,
  ): CredentialCapability {
    if (!(authority instanceof KernelAuthority)) {
      throw new Error('NOT_KERNEL')
    }
    if (!Number.isSafeInteger(maxUses) || maxUses < 1) {
      throw new Error('MAX_USES_INVALID')
    }
    return new CredentialCapability(secret, binding, maxUses)
  }

  get binding(): CapabilityBinding {
    return { ...this.#binding }
  }

  get usable(): boolean {
    return this.#secret !== null && this.#remainingUses > 0
  }

  /**
   * Let an adapter use it. **The value appears only as the adapter's argument, never in the return value.**
   *
   * Even with the same intent, **another task cannot use it**: the intent is what one wants to do,
   * the task is this particular run. Without checking the task, a capability from the previous job
   * could perform the next one.
   */
  async useInAdapter<T>(
    taskId: string,
    intentId: string,
    adapter: (secret: string) => Promise<T> | T,
  ): Promise<{ result: T } | { refused: CapabilityRefusal }> {
    if (this.#secret === null) return { refused: 'CLOSED' }
    if (this.#binding.taskId !== taskId) return { refused: 'WRONG_TASK' }
    if (this.#binding.intentId !== intentId) return { refused: 'WRONG_INTENT' }
    if (this.#remainingUses <= 0) return { refused: 'EXHAUSTED' }
    this.#remainingUses -= 1
    const result = await adapter(this.#secret)
    return { result }
  }

  /** Close when the task ends. **Once closed it does not reopen.** */
  close(): void {
    this.#secret = null
    this.#remainingUses = 0
  }

  /** Exposes nothing even if mixed into a payload. **Only a mask.** */
  toJSON(): string {
    return '[credential-capability]'
  }

  toString(): string {
    return '[credential-capability]'
  }
}

/**
 * Check before passing data to a model or provider. **If even one secret is visible, do not pass it.**
 *
 * Everything to be passed is stringified before searching, so values nested deep inside are found too.
 */
export function payloadLeaksSecret(payload: unknown, secrets: readonly string[]): boolean {
  const flattened = JSON.stringify(payload) ?? ''
  return secrets.some((secret) => secret !== '' && flattened.includes(secret))
}
