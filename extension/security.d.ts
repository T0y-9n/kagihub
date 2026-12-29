export function usernameHint(username: string): string
/** The credential as the extension keeps it, or null when anything in it is refused. Only the keys the PWA reads are typed. */
export function validateCredential(value: unknown): ({ id: string; urls: string[]; equivalentHosts: string[] } & Record<string, unknown>) | null
/** A card or address fill item as the extension keeps it, or null when anything in it is refused. */
export function validateFillItem(value: unknown): ({ id: string } & Record<string, unknown>) | null
