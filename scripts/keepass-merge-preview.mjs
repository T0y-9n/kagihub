#!/usr/bin/env node
/**
 * Offline merge preview for several KeePass XML (2.x) files.
 * Runs the same logic as src/features/import/keepass-merge.ts in Node, without unlocking the vault, and writes
 *   <dir>/merged.xml : merged result (KeePass XML 2.x, plaintext, losing versions kept in History)
 *   <dir>/report.md  : statistics only (no password, user name or note value is ever written)
 *
 * Usage: node scripts/keepass-merge-preview.mjs [dir=.secrets/keepass-merge] [--include-recycle-bin]
 *        [--date=YYYY-MM-DD]
 * Reads the *.xml files directly under dir (except merged.xml) in name order.
 */
import { readdirSync, readFileSync, writeFileSync } from 'node:fs'
import { basename, join, resolve } from 'node:path'
import { pathToFileURL } from 'node:url'
import { register } from 'tsx/esm/api'

const args = process.argv.slice(2)
const dir = resolve(args.find((arg) => !arg.startsWith('--')) ?? '.secrets/keepass-merge')
const includeRecycleBin = args.includes('--include-recycle-bin')
const mergeDate = args.find((arg) => arg.startsWith('--date='))?.slice(7) ?? new Date().toISOString().slice(0, 10)

const unregister = register()
const root = resolve(import.meta.dirname, '..')
const { parseKeePassXml } = await import(pathToFileURL(join(root, 'src/features/import/keepass.ts')).href)
const { mergeKeePassDocuments, verifyMerge, toKeePassXml } = await import(pathToFileURL(join(root, 'src/features/import/keepass-merge.ts')).href)

const files = readdirSync(dir).filter((name) => /\.xml$/i.test(name) && name.toLowerCase() !== 'merged.xml').sort()
if (files.length < 2) { console.error(`統合対象の XML が 2 本未満です: ${dir}`); process.exit(2) }
const sources = files.map((name) => ({ name: basename(name, '.xml'), document: parseKeePassXml(readFileSync(join(dir, name), 'utf8')) }))

const result = mergeKeePassDocuments(sources, { includeRecycleBin, mergeDate })
const xml = toKeePassXml(result)
writeFileSync(join(dir, 'merged.xml'), xml, 'utf8')

// Check 1: source files -> merged result (in memory)
const verifyMemory = await verifyMerge(sources, result, { includeRecycleBin })
// Check 2: read back the written merged.xml and repeat the check (the file was written correctly)
const reread = parseKeePassXml(readFileSync(join(dir, 'merged.xml'), 'utf8'))
const verifyFile = await verifyMerge(sources, { document: reread }, { includeRecycleBin })

const summary = result.summary
const uuidSets = sources.map((source) => new Set(source.document.entries.filter((entry) => includeRecycleBin || !entry.inRecycleBin).map((entry) => entry.uuid)))
const common = [...uuidSets[0]].filter((uuid) => uuidSets.every((set) => set.has(uuid))).length
const onlyIn = sources.map((source, index) => [...uuidSets[index]].filter((uuid) => uuidSets.every((set, other) => other === index || !set.has(uuid))).length)
const labelCounts = new Map()
for (const candidate of result.notesCandidates) labelCounts.set(candidate.label, (labelCounts.get(candidate.label) ?? 0) + 1)
const byParent = new Map()
for (const candidate of result.notesCandidates) byParent.set(candidate.parentPath, (byParent.get(candidate.parentPath) ?? 0) + 1)

const lines = [
  `# KeePass 統合レポート (${mergeDate})`, '',
  '統計のみ。パスワード・ID・備考の値は書かない。', '',
  '## 入力', '', '| 出典 | エントリ | ごみ箱 | グループ |', '|---|---:|---:|---:|',
  ...summary.files.map((file) => `| ${file.name} | ${file.entries} | ${file.recycleBin} | ${file.groups} |`), '',
  `- ごみ箱の扱い: ${includeRecycleBin ? '含める' : '除外'} (除外 ${summary.excludedRecycleBin} 件)`,
  `- 全本共通 UUID: ${common}`, ...sources.map((source, index) => `- ${source.name} のみ: ${onlyIn[index]}`), '',
  '## 統合結果', '',
  `- 採用 (統合後エントリ数): ${summary.adopted}`,
  `- 同一 (複数本にあり差分なし): ${summary.identical}`,
  `- 更新採用 (差分あり・更新日時の新しい方を採用): ${summary.updated}`,
  `- 追加 (1 本にしか無い): ${summary.added}`,
  `- 採用の出典内訳: ${Object.entries(summary.bySource).map(([name, count]) => `${name} ${count}`).join(' / ')}`,
  `- グループ (入れ子そのまま): ${result.document.groups.length}`,
  `- 備考を両方保持したエントリ: ${result.entries.filter((entry) => entry.losers.some((loser) => loser.diffFields.includes('notes'))).length}`,
  `- 差分フィールドの内訳 (更新採用分): ${countDiffFields(result.entries)}`, '',
  '## 統合候補 (同名サービスが別階層に散っている — 自動では動かさない)', '',
  `- 件数: ${summary.unifyCandidates}`,
  ...result.unifyCandidates.map((candidate) => `- [${candidate.reason === 'title' ? 'Title' : 'URL host'}] ${candidate.members.map((member) => member.fullPath).join(' ⇔ ')}`), '',
  '## 備考由来候補 (「ラベル: 値」行 — 取込時に 1 件ずつ承認)', '',
  `- 件数: ${summary.notesCandidates} (親エントリ ${byParent.size} 件)`,
  '- ラベル別: ' + ([...labelCounts.entries()].sort((a, b) => b[1] - a[1]).map(([label, count]) => `${label} ${count}`).join(' / ') || '(なし)'),
  '', '| 親パス | 候補数 | ラベル |', '|---|---:|---|',
  ...[...byParent.keys()].map((parentPath) => `| ${parentPath} | ${byParent.get(parentPath)} | ${result.notesCandidates.filter((candidate) => candidate.parentPath === parentPath).map((candidate) => candidate.label).join(', ')} |`), '',
  '## 検証', '',
  `- メモリ上: ${verifyMemory.ok ? '一致' : '不一致'} — UUID ${verifyMemory.foundUuids}/${verifyMemory.expectedUuids}、採用フィールド SHA-256 照合 ${verifyMemory.fieldsChecked}、備考保持確認 ${verifyMemory.notesChecked}、不一致 ${verifyMemory.mismatches.length}`,
  `- merged.xml 再読込: ${verifyFile.ok ? '一致' : '不一致'} — UUID ${verifyFile.foundUuids}/${verifyFile.expectedUuids}、採用フィールド SHA-256 照合 ${verifyFile.fieldsChecked}、備考保持確認 ${verifyFile.notesChecked}、不一致 ${verifyFile.mismatches.length}`,
  ...[...verifyMemory.mismatches, ...verifyFile.mismatches].map((item) => `  - ${item.fullPath} — ${item.field}: ${item.reason}`),
  `- merged.xml: ${Buffer.byteLength(xml, 'utf8').toLocaleString()} bytes、History 保持 ${result.entries.reduce((sum, entry) => sum + entry.previousVersions.length, 0)} 版`, '',
]
writeFileSync(join(dir, 'report.md'), lines.join('\n'), 'utf8')
console.log(lines.join('\n'))
await unregister()

function countDiffFields(entries) {
  const counts = new Map()
  for (const entry of entries) for (const loser of entry.losers) for (const field of loser.diffFields) counts.set(field, (counts.get(field) ?? 0) + 1)
  return [...counts.entries()].map(([field, count]) => `${field} ${count}`).join(' / ') || '(なし)'
}
