#!/usr/bin/env node
/**
 * Counts what is in KeePass but not in the vault. **Values are never touched.**
 *
 * Before KeePass is retired we need to know **whether it holds anything the vault does not**, such as
 * entries still being added to KeePass while both are in use. Noticing after deleting it is too late.
 *
 * What is read and what is not
 *   read     : Title / URL / group name
 *   not read : Password / UserName / Notes / TOTP
 *   So they never reach the report either. **What matching does not need is never picked up at all.**
 *
 * Usage:
 *   node scripts/keepass-vault-diff.mjs <keepass.xml> <vault-outline.json> [--out report.md]
 *
 * `vault-outline.json` comes from the vault's outline (catalog) export
 * ({ entries: [{ kind, title, url, tags, parentId }] }).
 * `keepass.xml` comes from KeePass "Export -> KeePass XML (2.x)".
 * **.kdbx is encrypted, so this tool cannot open it** (it does not handle master passwords).
 */
import { readFileSync, writeFileSync } from 'node:fs'
import { join, resolve } from 'node:path'
import { pathToFileURL } from 'node:url'
import { register } from 'tsx/esm/api'

const args = process.argv.slice(2)
const outIndex = args.indexOf('--out')
const outPath = outIndex >= 0 ? args[outIndex + 1] : args.find((a) => a.startsWith('--out='))?.slice(6)
const files = args.filter((a, index) => !a.startsWith('--') && (outIndex < 0 || index !== outIndex + 1))
if (files.length < 2 || (outIndex >= 0 && !outPath)) {
  console.error('使い方: node scripts/keepass-vault-diff.mjs <keepass.xml> <vault-outline.json> [--out report.md]')
  process.exit(2)
}
const [xmlPath, outlinePath] = files.map((f) => resolve(f))

const unregister = register()
const root = resolve(import.meta.dirname, '..')
const { parseKeePassXml } = await import(pathToFileURL(join(root, 'src/features/import/keepass.ts')).href)
unregister()

/** Absorbs variations in titles: full-width spaces, symbols and letter case are treated as equal. */
function normTitle(value) {
  return String(value ?? '')
    .normalize('NFKC')
    .toLowerCase()
    .replace(/[\s　]+/gu, '')
    .replace(/[()（）［］\[\]「」【】・:：/\\|_-]+/gu, '')
    .trim()
}

/** Compare hosts only. Requiring path or query to match would count one site as two different ones. */
function host(value) {
  const raw = String(value ?? '').trim()
  if (!raw) return ''
  try {
    return new URL(raw.includes('://') ? raw : `https://${raw}`).hostname.toLowerCase().replace(/^www\./u, '')
  } catch {
    return ''
  }
}

const outline = JSON.parse(readFileSync(outlinePath, 'utf8'))
const vaultEntries = (outline.entries ?? []).filter((e) => e.kind !== 'group')
const vaultTitles = new Set(vaultEntries.map((e) => normTitle(e.title)).filter(Boolean))
const vaultHosts = new Set(vaultEntries.map((e) => host(e.url)).filter(Boolean))

const doc = parseKeePassXml(readFileSync(xmlPath, 'utf8'))
const kpEntries = (doc.entries ?? []).filter((e) => !e.deleted)

const rows = kpEntries.map((e) => {
  const t = normTitle(e.title)
  const h = host(e.url) || host(e.extraUrls?.[0])
  const byTitle = Boolean(t) && vaultTitles.has(t)
  const byHost = Boolean(h) && vaultHosts.has(h)
  return { title: e.title, url: e.url, group: (e.groupPath ?? []).join(' / '), byTitle, byHost }
})

const missing = rows.filter((r) => !r.byTitle && !r.byHost)
const onlyHost = rows.filter((r) => !r.byTitle && r.byHost)
const matched = rows.filter((r) => r.byTitle)

const lines = []
lines.push('# KeePass と金庫の差分', '')
lines.push(`- KeePass の項目: **${rows.length}**`)
lines.push(`- 金庫の項目: **${vaultEntries.length}** (URL 付き ${vaultHosts.size})`)
lines.push(`- 名前で一致: **${matched.length}**`)
lines.push(`- 名前は違うがサイトが同じ: **${onlyHost.length}**`)
lines.push(`- **金庫に見当たらない: ${missing.length}**`, '')
lines.push('> 値 (パスワード・ID・備考) は読んでいないので、ここには出ない。', '')
if (missing.length) {
  lines.push('## 金庫に見当たらないもの', '')
  lines.push('| KeePass のグループ | 名前 | URL |')
  lines.push('|---|---|---|')
  for (const r of missing) {
    lines.push(`| ${r.group || '(なし)'} | ${r.title || '(名前なし)'} | ${r.url || ''} |`)
  }
  lines.push('')
}
if (onlyHost.length) {
  lines.push('## 名前は違うが、同じサイトが金庫にある (二重登録の疑い)', '')
  lines.push('| KeePass のグループ | 名前 | URL |')
  lines.push('|---|---|---|')
  for (const r of onlyHost) {
    lines.push(`| ${r.group || '(なし)'} | ${r.title || '(名前なし)'} | ${r.url || ''} |`)
  }
  lines.push('')
}
const report = lines.join('\n')
if (outPath) {
  writeFileSync(resolve(outPath), report, 'utf8')
  console.log(`書き出した: ${resolve(outPath)}`)
} else {
  console.log(report)
}
