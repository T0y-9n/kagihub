import type { CtapCreateAnswer, CtapGetAnswer, NativePasskeyRequest } from './nativePasskey'
import {
  createPasskeyCredential, createPasskeyForClientDataHash, getPasskeyAssertion, getPasskeyAssertionForClientDataHash,
  type StoredPasskey, type WebAuthnCreateResponseJson, type WebAuthnGetResponseJson,
} from './webauthn'

type CreateRequest = Extract<NativePasskeyRequest, { type: 'passkey.create' }>
type GetRequest = Extract<NativePasskeyRequest, { type: 'passkey.get' }>

/** A browser that demands user verification gets it from the app. Windows verifies its own requests before the plugin asks. */
export function needsLocalVerification(request: NativePasskeyRequest): boolean {
  return !('source' in request) && request.user_verification
}

/**
 * Builds the answer to a bridged passkey creation. Browser-bridge requests (from the extension) get
 * WebAuthn JSON; Windows plugin requests get the CTAP pieces the provider encodes with webauthn.dll.
 */
export async function answerPasskeyCreate(request: CreateRequest, userVerified = false): Promise<{
  created: { privateKeyPem: string; credentialId: string }
  response: WebAuthnCreateResponseJson | CtapCreateAnswer
}> {
  if (request.expires_at_ms <= Date.now()) throw new Error('passkey request expired')
  if ('source' in request) {
    const made = await createPasskeyForClientDataHash({
      rpId: request.rp_id, clientDataHash: request.client_data_hash, userHandle: request.user_handle,
      username: request.username, userVerification: request.user_verification,
    })
    return {
      created: { privateKeyPem: made.privateKeyPem, credentialId: made.credentialId },
      response: { kind: 'ctap', credential_id: made.credentialId, authenticator_data: made.authenticatorData, attestation_object: made.attestationObject },
    }
  }
  if (request.user_verification && !userVerified) throw new Error('passkey user verification required')
  const created = await createPasskeyCredential({
    rpId: request.rp_id, origin: request.origin, challenge: request.challenge,
    userHandle: request.user_handle, username: request.username, userVerification: userVerified,
  })
  return { created: { privateKeyPem: created.privateKeyPem, credentialId: created.credentialId }, response: created.response }
}

export async function answerPasskeyGet(request: GetRequest, stored: StoredPasskey, userVerified = false): Promise<{
  signCount: number
  response: WebAuthnGetResponseJson | CtapGetAnswer
}> {
  if (request.expires_at_ms <= Date.now()) throw new Error('passkey request expired')
  if ('source' in request) {
    const signed = await getPasskeyAssertionForClientDataHash(
      { rpId: request.rp_id, clientDataHash: request.client_data_hash, userVerification: request.user_verification }, stored)
    return {
      signCount: signed.signCount,
      response: { kind: 'ctap', credential_id: signed.credentialId, authenticator_data: signed.authenticatorData,
        signature: signed.signature, user_handle: signed.userHandle },
    }
  }
  if (request.user_verification && !userVerified) throw new Error('passkey user verification required')
  const assertion = await getPasskeyAssertion({
    rpId: request.rp_id, origin: request.origin, challenge: request.challenge, userVerification: userVerified,
  }, stored)
  return { signCount: assertion.signCount, response: assertion.response }
}

/** WebAuthn excludeCredentials: a site must not get a second passkey on an authenticator that already holds one. */
export function isExcludedByVault(request: CreateRequest, vaultCredentialIds: readonly string[]): boolean {
  if (!('source' in request) || request.exclude_credentials.length === 0) return false
  const held = new Set(vaultCredentialIds)
  return request.exclude_credentials.some(id => held.has(id))
}
