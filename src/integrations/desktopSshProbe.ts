import { invoke } from '@tauri-apps/api/core'
import type { VaultEntry } from '../features/vault/types'
import { t } from '../i18n/translate.ts'

export interface SshProbeApproval {
  host: string
  user: string
  port: number
  keyFingerprint: string
  hostKeyFingerprint: string
  entryId: string
  profileVersion: string
  requests: Array<{ requestHandle: string; expiresAt: number; requester: 'code-rei-adapter-host' | 'key-vault-cli' }>
}

export interface HttpsProbeApproval extends Pick<SshProbeApproval, 'entryId' | 'profileVersion' | 'requests'> {
  url: string
}

export interface EnvProbeApproval extends Pick<SshProbeApproval, 'entryId' | 'profileVersion' | 'requests'> {
  program: string
  args: string[]
  purpose: string
  environmentName: string
  programSha256: string
}

export type DesktopProbeApproval = SshProbeApproval | HttpsProbeApproval | EnvProbeApproval

export function pendingDesktopSshProbe(): Promise<SshProbeApproval | null> {
  return invoke('ssh_probe_pending')
}

/** Says why a waiting SSH test cannot be shown. Other failures (nothing paired yet, broker not up) are not the person's to fix here. */
export function sshProbeSetupProblem(error: unknown): string | null {
  switch (error) {
    case 'SSH_KEY_TYPE_UNSUPPORTED': return t('SSH の接続試験に使えない種類の鍵です。Ed25519・RSA・ECDSA の鍵を使ってください。')
    case 'SSH_KEY_FINGERPRINT_MISMATCH': return t('SSH の接続試験の設定にある鍵の指紋が、鍵のファイルと一致しません。')
    case 'SSH_HOST_KEY_INVALID': return t('SSH の接続試験の設定にあるサーバーの鍵を読めません。')
    case 'SSH_PROFILE_INVALID':
    case 'SSH_PROFILE_UNAVAILABLE': return t('SSH の接続試験の設定ファイルを読めません。設定を確かめてください。')
    default: return null
  }
}

export async function pendingDesktopProbe(onProblem?: (text: string) => void): Promise<DesktopProbeApproval | null> {
  const [ssh, https, env] = await Promise.allSettled([
    pendingDesktopSshProbe(),
    invoke<HttpsProbeApproval | null>('https_probe_pending'),
    invoke<EnvProbeApproval | null>('env_probe_pending'),
  ])
  const problem = ssh.status === 'rejected' ? sshProbeSetupProblem(ssh.reason) : null
  if (problem) onProblem?.(problem)
  return (ssh.status === 'fulfilled' && ssh.value)
    || (https.status === 'fulfilled' && https.value)
    || (env.status === 'fulfilled' && env.value)
    || null
}

export function decideDesktopProbe(
  approval: DesktopProbeApproval, requestHandle: string, generation: number, secret: string | null,
): Promise<void> {
  if ('program' in approval) {
    return invoke('env_probe_decide', {
      requestHandle, profileVersion: approval.profileVersion, generation, environmentValue: secret,
    })
  }
  if ('url' in approval) {
    return invoke('https_probe_decide', {
      requestHandle, profileVersion: approval.profileVersion, generation, bearerToken: secret,
    })
  }
  return decideDesktopSshProbe(requestHandle, approval.profileVersion, generation, secret)
}

export function decideDesktopSshProbe(
  requestHandle: string, profileVersion: string, generation: number, passphrase: string | null,
): Promise<void> {
  return invoke('ssh_probe_decide', { requestHandle, profileVersion, generation, passphrase })
}

function registeredProbeEntry(entries: readonly VaultEntry[], id: string): VaultEntry | undefined {
  const matches = entries.filter(entry => entry.id === id && entry.space === 'personal')
  const entry = matches.length === 1 ? matches[0] : undefined
  return entry && !entry.archived && !entry.fillOnly ? entry : undefined
}

export function registeredSshProbeEntry(entries: readonly VaultEntry[], id: string): VaultEntry | undefined {
  const entry = registeredProbeEntry(entries, id)
  return entry && (entry.kind === 'login' || entry.kind === 'server') ? entry : undefined
}

export function registeredHttpsProbeEntry(entries: readonly VaultEntry[], id: string): VaultEntry | undefined {
  const entry = registeredProbeEntry(entries, id)
  return entry?.kind === 'env' ? entry : undefined
}

export function registeredHttpsProbeToken(entry: VaultEntry): string | undefined {
  const fields = entry.fields.filter(field => field.purpose === 'env-value')
  return entry.kind === 'env' && fields.length === 1 && fields[0]?.sensitive ? fields[0].value || undefined : undefined
}

export function registeredEnvProbeValue(entry: VaultEntry, name: string): string | undefined {
  const names = entry.fields.filter(field => field.purpose === 'env-name')
  return names.length === 1 && names[0]?.value === name ? registeredHttpsProbeToken(entry) : undefined
}

export function registeredSshProbePassphrase(entry: VaultEntry): string | undefined {
  const purpose = entry.kind === 'server' ? 'server-password' : 'password'
  const fields = entry.fields.filter(field => field.purpose === purpose)
  return fields.length === 1 ? fields[0]?.value || undefined : undefined
}
