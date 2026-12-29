import { expect, it } from 'vitest'
import { mapWithLimit } from './breachCheck'

it('never runs more than the limit at once and keeps the order of the answers', async () => {
  let running = 0, most = 0
  const answers = await mapWithLimit(Array.from({ length: 30 }, (_, index) => index), 6, async (value) => {
    running += 1
    most = Math.max(most, running)
    await new Promise(resolve => setTimeout(resolve, 1 + value % 3))
    running -= 1
    return value * 2
  })
  expect(answers).toEqual(Array.from({ length: 30 }, (_, index) => index * 2))
  expect(most).toBe(6)
})
