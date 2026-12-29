export declare const LIFETIMES_SECONDS: readonly number[]
export declare const VIEW_COUNTS: readonly number[]
export interface ShareRelayOptions {
  now?: () => number
  maxCiphertextBytes?: number
  maxShares?: number
  maxFailedOpens?: number
  /** Size of all links held at once. Default 512 MiB. */
  maxTotalBytes?: number
  rateLimit?: { windowMs: number; max: number }
  /** How many links one sender may make. Default 30 an hour. */
  createLimit?: { windowMs: number; max: number }
  trustProxy?: boolean
  argon2Path?: string
  /** false leaves out the card boxes (card-box.mjs). Default true. */
  cardBoxes?: boolean
  /** My Number card boxes held at once (card-box.mjs). Default 1000. */
  maxCardBoxes?: number
}
export interface ShareRelay {
  listen(port?: number, host?: string): Promise<number>
  close(): Promise<void>
}
export declare function createShareRelay(options?: ShareRelayOptions): ShareRelay
