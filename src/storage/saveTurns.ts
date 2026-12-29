/**
 * The order in which the open vault is saved.
 *
 * A save reads the open vault, encrypts for a moment and stores the result only when nothing else was
 * stored meanwhile. Writes the app makes by itself (activity rows, app permissions, the extension's
 * records) therefore take turns, and a save from the screen waits for the one that is running.
 *
 * `current` is held by the save from the screen. A second press during it is not queued: it would
 * store the same form twice.
 */
export class SaveTurns {
  #held = false
  #background = 0
  #released: (() => void)[] = []
  /** Settles when the background writes known now are done. */
  turn: Promise<void> = Promise.resolve()

  get current(): boolean { return this.#held }
  set current(held: boolean) {
    this.#held = held
    if (!held) for (const go of this.#released.splice(0)) go()
  }

  /**
   * Whether a save from the screen has to wait: `while (saves.waiting) await saves.turn`, then read the
   * open vault and set `current` with no await in between.
   */
  get waiting(): boolean { return this.#background > 0 && !this.#held }

  /** Runs one background write after those before it and after the save from the screen. `task` reads the open vault itself. */
  inBackground<T>(task: () => Promise<T>): Promise<T> {
    this.#background += 1
    const operation = this.turn.then(async () => {
      while (this.#held) await new Promise<void>((go) => { this.#released.push(go) })
      return task()
    }).finally(() => { this.#background -= 1 })
    this.turn = operation.then(() => undefined, () => undefined)
    return operation
  }
}
