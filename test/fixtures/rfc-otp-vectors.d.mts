export type OtpAlgorithm = 'SHA1' | 'SHA256' | 'SHA512'
export const SEED_ASCII: Readonly<Record<OtpAlgorithm, string>>
export const SEED_BASE32: Readonly<Record<OtpAlgorithm, string>>
export const RFC6238: ReadonlyArray<Readonly<{ seconds: number } & Record<OtpAlgorithm, string>>>
export const RFC4226: ReadonlyArray<string>
export const KEEPASSXC_STEAM: Readonly<{ base32: string }>
