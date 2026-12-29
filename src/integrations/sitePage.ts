import { invoke, isTauri } from '@tauri-apps/api/core'
import { t } from '../i18n/translate.ts'

/**
 * Opens a site's page (the password change page) in the person's browser. The desktop window (WebView2)
 * would open it inside itself, where the person is not signed in, so it asks the shell to open the default
 * browser instead. Only HTTP(S) URLs without credentials are accepted on both sides.
 */
export function sitePageUrl(url: string): string {
  const parsed = new URL(url)
  if ((parsed.protocol !== 'http:' && parsed.protocol !== 'https:') || parsed.username || parsed.password) {
    throw new Error(t('http または https のページだけを開けます。'))
  }
  return parsed.href
}

export async function openSitePage(url: string): Promise<void> {
  const href = sitePageUrl(url)
  if (isTauri()) { await invoke('open_site_page', { url: href }); return }
  window.open(href, '_blank', 'noopener,noreferrer')
}

// One address only: no list (comma), no headers (?cc=, ?bcc=, ?body=) and no percent escapes, so a note
// cannot add hidden recipients or text. The Rust side (site_page::mail_link_url) checks the same shape.
const MAIL_LOCAL = /^[A-Za-z0-9_+-]+(?:\.[A-Za-z0-9_+-]+)*$/u
const MAIL_LABEL = /^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$/u

/** Returns the normalized `mailto:` link for one well-formed address, or null for anything else. */
export function mailLinkUrl(value: string): string | null {
  if (!/^mailto:/iu.test(value)) return null
  const address = value.slice('mailto:'.length)
  if (address.length > 254) return null
  const at = address.indexOf('@')
  if (at < 1 || at !== address.lastIndexOf('@')) return null
  const local = address.slice(0, at)
  const labels = address.slice(at + 1).split('.')
  if (local.length > 64 || !MAIL_LOCAL.test(local)) return null
  if (labels.length < 2 || !labels.every(label => MAIL_LABEL.test(label))) return null
  return `mailto:${address}`
}

/** Opens a note link: http(s) pages in the browser, a one-address `mailto:` in the mail app. */
export async function openNoteLink(url: string): Promise<void> {
  if (!/^mailto:/iu.test(url)) { await openSitePage(url); return }
  const href = mailLinkUrl(url)
  if (!href) throw new Error(t('宛先が 1 件のメールのリンクだけを開けます。'))
  if (isTauri()) { await invoke('open_mail_link', { url: href }); return }
  window.open(href, '_blank', 'noopener,noreferrer')
}
