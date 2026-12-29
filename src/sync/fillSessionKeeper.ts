/**
 * The fill session carries a short expiry so a crash cannot leave it usable, which means it has to be
 * written again while the vault stays unlocked.
 */
export class FillSessionKeeper<T> {
  private readonly write: (value: T, expiresAt: string) => Promise<void>
  private readonly renewEveryMs: number
  private readonly lifetimeMs: number
  private generation = 0
  private timer: ReturnType<typeof setTimeout> | undefined

  constructor(write: (value: T, expiresAt: string) => Promise<void>, renewEveryMs: number, lifetimeMs: number) {
    this.write = write
    this.renewEveryMs = renewEveryMs
    this.lifetimeMs = lifetimeMs
  }

  /** False when there was nothing to write, or stop() came first. */
  async start(load: () => Promise<T | null>): Promise<boolean> {
    this.stop()
    const generation = this.generation
    const value = await load()
    if (value === null || generation !== this.generation) return false
    await this.write(value, this.expiry())
    if (generation !== this.generation) return false
    this.schedule(generation, load, value)
    return true
  }

  stop(): void {
    this.generation += 1
    clearTimeout(this.timer)
    this.timer = undefined
  }

  private expiry(): string {
    return new Date(Date.now() + this.lifetimeMs).toISOString()
  }

  private schedule(generation: number, load: () => Promise<T | null>, last: T): void {
    this.timer = setTimeout(async () => {
      const value = await load().catch(() => last)
      if (value === null || generation !== this.generation) return
      await this.write(value, this.expiry()).catch(() => undefined)
      if (generation === this.generation) this.schedule(generation, load, value)
    }, this.renewEveryMs)
  }
}
