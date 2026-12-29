#!/usr/bin/env node
/**
 * Gathers evidence from real processes. **Unit tests cannot show "locked right after startup".**
 *
 * Run it twice against the same storage (a file):
 *   1st run: creates a device ID, unlocks, signs, locks and exits
 *   2nd run: a separate process. Shows that it cannot sign right after startup and that the device ID
 *            is the same
 *
 * **No private key, seed or decryption material is printed.** Only the device ID (not a secret),
 * whether signing works, and the generation.
 *
 * Usage: node scripts/device-signer-process-evidence.mjs <state file>
 */
import { readFileSync, writeFileSync, existsSync } from 'node:fs'
import { resolve } from 'node:path'
import { pathToFileURL } from 'node:url'
import { register } from 'tsx/esm/api'

const statePath = resolve(process.argv[2] ?? '.kv-device-evidence.json')
const unregister = register()
const root = resolve(import.meta.dirname, '..')
const { UnlockSigner, initialState, loadOrCreateDeviceIdentity, lock, refusalToSign } = await import(
  pathToFileURL(resolve(root, 'src/core/deviceIdentity.ts')).href
)
unregister()

// Make a file look like Storage (the storage of one installation)
const disk = existsSync(statePath) ? JSON.parse(readFileSync(statePath, 'utf8')) : {}
const storage = {
  getItem: (key) => (key in disk ? disk[key] : null),
  setItem: (key, value) => {
    disk[key] = value
    writeFileSync(statePath, JSON.stringify(disk), 'utf8')
  },
}

const identity = loadOrCreateDeviceIdentity(storage)
const started = initialState()
const noRevocations = {
  revokedDeviceIds: new Set(),
  revokedSigningKeyIds: new Set(),
  minimumEpoch: 0,
}

// Important: right after startup nothing is unlocked, so signing is impossible
const atStartup = refusalToSign(started.signer, identity.deviceId, 'key-1', 0, noRevocations)

// Simulate unlock: import the pkcs8 as if decrypted from the envelope (generated for this test)
const pair = await crypto.subtle.generateKey({ name: 'Ed25519' }, true, ['sign', 'verify'])
const pkcs8 = new Uint8Array(await crypto.subtle.exportKey('pkcs8', pair.privateKey))
const signer = await UnlockSigner.importForUnlock(pkcs8, 1)
const afterUnlock = refusalToSign(signer, identity.deviceId, 'key-1', 1, noRevocations)
const signatureLength = (await signer.sign(new Uint8Array([1, 2, 3]), 1)).length

// Lock
const nextEpoch = lock(signer, { value: 1 })
const afterLock = refusalToSign(signer, identity.deviceId, 'key-1', nextEpoch.value, noRevocations)

console.log(
  JSON.stringify(
    {
      deviceId: identity.deviceId,
      startedLocked: atStartup === 'LOCKED',
      refusalAtStartup: atStartup,
      canSignAfterUnlock: afterUnlock === null,
      signatureLength,
      refusalAfterLock: afterLock,
      importedBytesZeroed: pkcs8.every((byte) => byte === 0),
      epochAfterLock: nextEpoch.value,
    },
    null,
    0,
  ),
)
