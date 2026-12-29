// ---- The shape of identity values ----
//
// The only shape `deviceId` and `signingKeyId` may take is defined **here and nowhere else**.
//
// Why a single place
//   With two different checks (a loose one that only counts characters, such as
//   `/^[0-9a-f-]{36}$/iu`, and a strict one that also checks version and variant), **if the loose side
//   fixes a value first, that device is stuck unable to sign**: the stored identity returns the same
//   value on every read, so it never heals and `DEVICE_ID_INVALID` keeps appearing.
//
//   Scattered validation also **breeds missed revocations**. Devices are stopped by naming their id,
//   so there must not be two definitions of what counts as an id.
//
// Why a separate file
//   The list of public symbols of `deviceIdentity` is itself an acceptance condition
//   ("there is only one entry point for signing"). Adding a shared check there would widen the list for
//   reasons unrelated to the signing boundary. **Keep unrelated concerns out of the measured boundary.**

/**
 * RFC 9562 versions 1 to 8, lower case, canonical hyphenation.
 *
 * `crypto.randomUUID()` always returns this shape, so every value we create passes.
 * A value that does not pass came from somewhere else and is not adopted as an identity.
 */
const IDENTITY_UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/u

export function isIdentityUuid(value: unknown): value is string {
  return typeof value === 'string' && IDENTITY_UUID.test(value)
}
