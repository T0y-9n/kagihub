export function uiLanguage(): 'ja' | 'en'
export function t(text: string, values?: Readonly<Record<string, string | number>>): string
export function translatePage(root?: Document): void
