export declare class ShareOpenError extends Error {
  code: 'gone' | 'denied' | 'broken' | 'rate-limited'
  pause?: { retryAfterSeconds: number; needsPassphrase?: boolean }
  constructor(code: 'gone' | 'denied' | 'broken' | 'rate-limited', message: string, pause?: ShareOpenError['pause'])
}
export interface ShareKdf { alg: 'argon2id'; salt: string; m: number; t: number; p: number }
export type Argon2id = (options: { password: string; salt: Uint8Array; iterations: number; parallelism: number; memorySize: number; hashLength: number; outputType: 'binary' }) => Promise<Uint8Array>
export declare function shareAad(kdf: ShareKdf | null): Uint8Array
export declare function deriveShareKeys(linkKey: Uint8Array, passphrase: string, kdf: ShareKdf | null, argon2id: Argon2id): Promise<{ access: string; content: CryptoKey }>
export declare function parseShareLink(link: string): { origin: string; id: string; key: string }
export declare function readShareMeta(link: string, options?: { fetch?: typeof fetch }): Promise<{ needsPassphrase: boolean; kdf: ShareKdf | null; expiresAt: string }>
export declare function openShareLink(link: string, options: { passphrase?: string; argon2id: Argon2id; fetch?: typeof fetch; meta?: { kdf: ShareKdf | null } }): Promise<{ title: string; items: { kind: string; label: string; value: string }[]; remaining: number }>
