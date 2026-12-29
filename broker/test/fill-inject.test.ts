import { describe, expect, it, vi } from 'vitest'
import { EventEmitter } from 'node:events'
import { fillInjectSpawnPlan, injectUnicode } from '../src/fill-inject.js'

describe('use_only OS inject', () => {
  it('keeps the typed value off argv and only writes it to stdin', async () => {
    const written: Buffer[] = []
    const child = new EventEmitter() as EventEmitter & { stdin: { write: (value: string) => boolean; end: () => void } }
    child.stdin = {
      write: (value: string) => { written.push(Buffer.from(value)); return true },
      end: () => { queueMicrotask(() => child.emit('close', 0)) },
    }
    const spawnImpl = vi.fn(() => child)
    await injectUnicode('s3cret', spawnImpl as unknown as typeof import('node:child_process').spawn)
    expect(JSON.stringify(spawnImpl.mock.calls)).not.toMatch(/s3cret/u)
    expect(fillInjectSpawnPlan().args.join('\n')).not.toMatch(/s3cret/u)
    expect(Buffer.concat(written).toString('utf8')).toBe('s3cret')
  })
})
