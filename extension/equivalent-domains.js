// Equivalent domains (Bitwarden "Equivalent domains"). The app decides which hosts are the same site as
// an entry (from its host and subdomain URL rules and the person's groups) and sends them per credential
// as `equivalentHosts`. Here they are only checked and matched: an https page on one of those hosts, or a
// subdomain of one, gets a score below a same-host match (80) and an identity-provider origin (70).

export const EQUIVALENT_SITE_SCORE = 60;
const MAX_EQUIVALENT_HOSTS = 50;
const HOST = /^(?=.{3,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/u;

/** [] when missing, the host list when every value is a lower-case host name, null otherwise. */
export function validateEquivalentHosts(value) {
  if (value === undefined) return [];
  if (!Array.isArray(value) || value.length > MAX_EQUIVALENT_HOSTS) return null;
  for (const host of value) {
    if (typeof host !== "string" || !HOST.test(host) || /\.[0-9]+$/u.test(host)) return null;
  }
  return [...new Set(value)];
}

export function equivalentHostMatches(pageUrl, hosts) {
  let page;
  try { page = new URL(pageUrl); } catch { return false; }
  if (page.protocol !== "https:") return false;
  const hostname = page.hostname.toLowerCase();
  return hosts.some((host) => hostname === host || hostname.endsWith(`.${host}`));
}

export function equivalentSiteScore(credential, pageUrl) {
  const hosts = Array.isArray(credential?.equivalentHosts) ? credential.equivalentHosts : [];
  return hosts.length > 0 && equivalentHostMatches(pageUrl, hosts) ? EQUIVALENT_SITE_SCORE : 0;
}
