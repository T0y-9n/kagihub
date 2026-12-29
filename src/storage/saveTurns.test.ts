import { expect, it } from 'vitest'
import { SaveTurns } from './saveTurns'

const later = (ms: number) => new Promise<void>(resolve => { setTimeout(resolve, ms) })

/** One counter stored the way the vault is: read, some work, write what was read plus one. */
function counter() {
  let stored = 0
  return { value: () => stored, add: async () => { const read = stored; await later(5); stored = read + 1 } }
}

it('runs background writes one after another', async () => {
  const saves = new SaveTurns(), count = counter()
  await Promise.all([saves.inBackground(count.add), saves.inBackground(count.add), saves.inBackground(count.add)])
  expect(count.value()).toBe(3)
})

it('makes a save from the screen wait for the background write, and the next background write wait for that save', async () => {
  const saves = new SaveTurns(), count = counter()
  const first = saves.inBackground(count.add)
  const pressed = (async () => {
    while (saves.waiting) await saves.turn
    expect(saves.current).toBe(false)
    saves.current = true
    try { await count.add() } finally { saves.current = false }
  })()
  const last = saves.inBackground(count.add)
  await Promise.all([first, pressed, last])
  expect(count.value()).toBe(3)
})

it('lets only one of two presses through, whether it was pressed during a background write or during a save', async () => {
  const saves = new SaveTurns()
  let taken = 0, refused = 0
  const press = async () => {
    while (saves.waiting) await saves.turn
    if (saves.current) { refused += 1; return }
    saves.current = true
    taken += 1
    await later(10)
    saves.current = false
  }
  const background = saves.inBackground(() => later(5))
  await Promise.all([press(), press(), background])
  expect([taken, refused]).toEqual([1, 1])

  const saving = press()
  const waiting = saves.inBackground(() => later(1))
  await press()
  await Promise.all([saving, waiting])
  expect([taken, refused]).toEqual([2, 2])
})

it('goes on after a background write that failed', async () => {
  const saves = new SaveTurns()
  await expect(saves.inBackground(() => Promise.reject(new Error('disk')))).rejects.toThrow('disk')
  expect(saves.waiting).toBe(false)
  await expect(saves.inBackground(() => Promise.resolve('saved'))).resolves.toBe('saved')
})
