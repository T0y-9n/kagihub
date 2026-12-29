export interface UseOnlyExtensionItem {
  catalog: { share_id: string; entry_ref: string; display_title: string; category_path: string; allowed_origins: string[]; usable: boolean }
  revision: number
  capsule: Record<string, unknown>
}
export const USE_ONLY_ALGORITHM: string
export function generateFillKeyPair(): Promise<{ deviceFillKeyId: string; privateKey: CryptoKey; publicKeyBase64url: string }>
export function openUseOnlyCapsuleWeb(capsule: Record<string, unknown>, privateKey: CryptoKey, allowedOrigins: readonly string[]): Promise<{
  fields: Array<{ purpose: string; value: string }>; macro_id: string | null
}>
export function validateUseOnlyItems(items: unknown): UseOnlyExtensionItem[]
export function useOnlyCandidates(items: readonly UseOnlyExtensionItem[], pageUrl: string): Array<{ entryRef: string; title: string; path: string }>
export function checkUseOnlyCapsule(item: UseOnlyExtensionItem, deviceFillKeyId: string): 'CAPSULE_NOT_READY' | null

export function openUseOnlyCatalogWeb(
  envelope: Record<string, unknown>,
  privateKey: CryptoKey,
  expected: import('../src/core/useOnlyCapsule').UseOnlyCatalogContext,
): Promise<{ display_title: string; category_path: string; allowed_origins: string[] }>
