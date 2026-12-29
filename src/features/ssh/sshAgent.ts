import { invoke, isTauri } from '@tauri-apps/api/core'
import { importOpenSshPrivateKey, signSshData } from './opensshKey'
import { itemFieldValue } from '../vault/itemKinds'
import type { VaultEntry } from '../vault/types'
import { nativeText } from '../../i18n/nativeText.ts'
import { t } from '../../i18n/translate.ts'

const ENABLED_KEY = 'key-vault.ssh-agent.enabled.v1'

export interface AgentIdentityInput {
  keyId: string
  title: string
  publicBlobBase64: string
}

export interface AgentStatus {
  enabled: boolean
  running: boolean
  pipeConflict: boolean
  message: string
}

export interface AgentSignRequest {
  requestId: string
  keyId: string
  keyTitle: string
  processName: string
  processPath: string | null
  processSignature: 'valid' | 'unsigned' | 'unverified' | 'unavailable'
  dataBase64: string
}

function fromBase64(value: string): Uint8Array { return Uint8Array.from(atob(value), char => char.charCodeAt(0)) }
function toBase64(value: Uint8Array): string {
  let binary = ''
  for (let offset = 0; offset < value.length; offset += 0x8000) binary += String.fromCharCode(...value.subarray(offset, offset + 0x8000))
  return btoa(binary)
}

export function readSshAgentEnabled(): boolean {
  try { return localStorage.getItem(ENABLED_KEY) === 'on' } catch { return false }
}

export function saveSshAgentEnabled(enabled: boolean): void {
  localStorage.setItem(ENABLED_KEY, enabled ? 'on' : 'off')
}

export function agentIdentities(entries: readonly VaultEntry[], unlocked: boolean): AgentIdentityInput[] {
  if (!unlocked) return []
  return entries.filter(entry => entry.kind === 'ssh-key' && itemFieldValue(entry, 'ssh-key-type') === 'ssh-ed25519')
    .flatMap(entry => {
      const parts = itemFieldValue(entry, 'ssh-public-key').trim().split(/\s+/)
      return parts.length >= 2 ? [{ keyId: entry.id, title: entry.title, publicBlobBase64: parts[1]! }] : []
    })
}

export async function configureSshAgent(enabled: boolean, unlocked: boolean, entries: readonly VaultEntry[]): Promise<AgentStatus> {
  if (!isTauri()) return { enabled: false, running: false, pipeConflict: false, message: t('デスクトップ版だけで使えます。') }
  return invoke<AgentStatus>('ssh_agent_configure', { enabled, unlocked, identities: agentIdentities(entries, unlocked) })
}

export async function sshAgentStatus(): Promise<AgentStatus> {
  if (!isTauri()) return { enabled: false, running: false, pipeConflict: false, message: t('デスクトップ版だけで使えます。') }
  return invoke<AgentStatus>('ssh_agent_status')
}

export async function nextSshAgentRequest(): Promise<AgentSignRequest | null> {
  if (!isTauri()) return null
  const request = await invoke<AgentSignRequest | null>('ssh_agent_next_request')
  return request && { ...request, processName: nativeText(request.processName) }
}

export async function respondSshAgent(requestId: string, signatureBlob?: Uint8Array): Promise<void> {
  if (!isTauri()) return
  await invoke('ssh_agent_respond', { requestId, signatureBlobBase64: signatureBlob ? toBase64(signatureBlob) : null })
}

export async function signAgentRequest(entry: VaultEntry, data: Uint8Array): Promise<Uint8Array> {
  const privateKey = itemFieldValue(entry, 'ssh-private-key')
  const material = await importOpenSshPrivateKey(privateKey, '')
  return signSshData(material, data)
}

export function requestData(request: AgentSignRequest): Uint8Array { return fromBase64(request.dataBase64) }
