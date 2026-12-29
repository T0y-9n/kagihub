// Types for the plain-JS module the extension service worker loads directly (it cannot load TypeScript).
export const EQUIVALENT_SITE_SCORE: number
export function validateEquivalentHosts(value: unknown): string[] | null
export function equivalentHostMatches(pageUrl: string, hosts: readonly string[]): boolean
export function equivalentSiteScore(credential: { equivalentHosts?: readonly string[] } | null | undefined, pageUrl: string): number
