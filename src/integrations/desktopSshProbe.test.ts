import { readFileSync } from 'node:fs'
import { describe, expect, it } from 'vitest'
import { sshProbeSetupProblem } from './desktopSshProbe'

describe('SSH connection test problems', () => {
  it('says why the test cannot be shown, using the codes the desktop side returns', () => {
    const rust = readFileSync('src-tauri/src/ssh_probe_desktop.rs', 'utf8')
    for (const code of ['SSH_KEY_TYPE_UNSUPPORTED', 'SSH_KEY_FINGERPRINT_MISMATCH', 'SSH_HOST_KEY_INVALID', 'SSH_PROFILE_INVALID', 'SSH_PROFILE_UNAVAILABLE']) {
      expect(rust).toContain(`"${code}"`)
      expect(sshProbeSetupProblem(code)).toMatch(/SSH/u)
    }
    expect(sshProbeSetupProblem('SSH_DESKTOP_NOT_PAIRED')).toBeNull()
  })
})
