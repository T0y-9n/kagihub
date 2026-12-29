import { readFileSync } from 'node:fs'
import { describe, expect, it } from 'vitest'

describe('SSH key screen layout contract', () => {
  it('uses the existing bounded modal backdrop', () => {
    const component = readFileSync(new URL('./SshKeyDialog.tsx', import.meta.url), 'utf8')
    const styles = readFileSync(new URL('../App.css', import.meta.url), 'utf8')

    expect(styles).toContain('.modal-backdrop')
    expect(component).toContain('className="modal-backdrop"')
  })
})

describe('SSH agent approval deadline contract', () => {
  it('starts one refusal deadline for each request instead of each render', () => {
    const component = readFileSync(new URL('./SshAgentDialog.tsx', import.meta.url), 'utf8')

    expect(component).toContain('onDenyRef.current = onDeny')
    expect(component).toContain('}, [request.requestId])')
  })
})
