// ---- Detect, right before use, a key buffer wiped by a lock ----
//
// A `Uint8Array` holding a key is **a live reference, not a value**. Locking zeroes the caller's
// buffer in place with `zeroizeInPlace` (and `clearVaultSession`), so
// **it can turn into 32 zero bytes across any await.**
//
// An all-zero key can be reproduced from public inputs alone. If anything encrypted with it **gets
// written, anyone who can read the device's storage can decrypt it**, and the real key will never open it.
// So everywhere a key is used, check **immediately before use**, **with no await in between**.
//
// Why a separate file
//   The same check is needed by both `deviceSigningKey` (personal DEK of the device signing key) and
//   `vaultPersistence` (space DEK). Writing it twice by hand allows only one copy to get fixed:
//   **scattered validation breeds leaks** (same reason and shape as `identityUuid`).

import { constantTimeEqual } from './encoding'

/** The value compared against. **Never modify it.** */
const ZEROIZED = new Uint8Array(32)

/**
 * Whether a 32-byte key buffer still holds key material.
 *
 * All 32 bytes are always scanned, **never returning early at the first surviving byte**
 * (`constantTimeEqual`), so timing does not reveal how much of the key remains.
 *
 * A wrong length also counts as not live. **Doubtful input is refused.**
 */
export function isLiveKeyBuffer(key: Uint8Array): boolean {
  return key.length === ZEROIZED.length && !constantTimeEqual(key, ZEROIZED)
}
