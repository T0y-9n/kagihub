import { invoke } from '@tauri-apps/api/core'
import type { WebAuthnCreateResponseJson, WebAuthnGetResponseJson } from './webauthn'

interface NativePasskeyBase {
  schema_version: 1
  request_id: string
  expires_at_ms: number
  origin: string
  rp_id: string
  challenge: string
  user_verification: boolean
}

export interface NativePasskeyCreateRequest extends NativePasskeyBase {
  type: 'passkey.create'
  username: string
  user_handle: string
}

export interface NativePasskeyGetRequest extends NativePasskeyBase {
  type: 'passkey.get'
  allow_credentials: string[]
}

/**
 * Requests written by key-vault-passkey-provider.exe when Windows asks the plugin. Windows has already
 * matched the caller's origin to rp_id and hashed the client data, so there is no origin or challenge.
 */
interface WindowsPasskeyBase {
  schema_version: 1
  request_id: string
  expires_at_ms: number
  source: 'windows'
  rp_id: string
  client_data_hash: string
  user_verification: boolean
}

export interface WindowsPasskeyCreateRequest extends WindowsPasskeyBase {
  type: 'passkey.create'
  rp_name: string
  username: string
  user_handle: string
  exclude_credentials: string[]
}

export interface WindowsPasskeyGetRequest extends WindowsPasskeyBase {
  type: 'passkey.get'
  allow_credentials: string[]
}

/** What the plugin encodes into the CTAP2 response; all values are base64url. */
export interface CtapCreateAnswer { kind: 'ctap'; credential_id: string; authenticator_data: string; attestation_object: string }
export interface CtapGetAnswer { kind: 'ctap'; credential_id: string; authenticator_data: string; signature: string; user_handle: string }

export type NativePasskeyRequest = NativePasskeyCreateRequest | NativePasskeyGetRequest | WindowsPasskeyCreateRequest | WindowsPasskeyGetRequest
export type NativePasskeyResponse = WebAuthnCreateResponseJson | WebAuthnGetResponseJson | CtapCreateAnswer | CtapGetAnswer

export async function readNativePasskeyRequest(): Promise<NativePasskeyRequest | null> {
  return invoke<NativePasskeyRequest | null>('passkey_pending')
}

export async function setNativePasskeyUnlocked(unlocked: boolean): Promise<void> {
  await invoke('passkey_set_unlocked', { unlocked })
}

/** `reason: 'excluded'` tells the Windows plugin to answer CTAP2_ERR_CREDENTIAL_EXCLUDED instead of "cancelled". */
export async function respondNativePasskey(request: NativePasskeyRequest, response?: NativePasskeyResponse, reason?: 'excluded'): Promise<void> {
  const requestId = request.request_id
  await invoke('passkey_respond', {
    requestId,
    windowsRequest: 'source' in request,
    response: response
      ? { schema_version: 1, request_id: requestId, status: 'ok', response }
      : { schema_version: 1, request_id: requestId, status: 'fallback', ...(reason ? { reason } : {}) },
  })
}
