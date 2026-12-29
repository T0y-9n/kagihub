// Counts the Japanese UI strings in .tsx and .ts sources that are not wrapped in t('...').
// Text that is data rather than UI (words matched against titles, values stored in the vault)
// is marked with an `i18n-data` comment just before its statement, property or literal and skipped.
// untranslated.test.ts keeps the count at zero. Test-time tooling only: nothing in
// the app imports this file, so `typescript` never reaches the bundle.
import { readdirSync, readFileSync } from 'node:fs'
import { join, relative } from 'node:path'
import ts from 'typescript'

/** Hiragana, katakana, CJK ideographs and the full-width forms used in the UI text. */
export const JAPANESE = /[぀-ヿ㐀-鿿！-｠]/u

export interface UntranslatedString { file: string; line: number; text: string }

/** True when the node is the first argument of a call to `t(...)` or `tKey(...)`. */
function insideT(node: ts.Node): boolean {
  let current: ts.Node = node
  // A template or a parenthesized string is still the argument itself.
  while (current.parent && (ts.isParenthesizedExpression(current.parent) || ts.isTemplateSpan(current.parent) || ts.isTemplateExpression(current.parent))) {
    current = current.parent
  }
  const parent = current.parent
  return Boolean(parent && ts.isCallExpression(parent) && ts.isIdentifier(parent.expression) && (parent.expression.text === 't' || parent.expression.text === 'tKey') && parent.arguments[0] === current)
}

/** Every Japanese string literal, template piece and JSX text in one source that is not passed to t(). */
export function untranslatedInSource(fileName: string, source: string): UntranslatedString[] {
  const file = ts.createSourceFile(fileName, source, ts.ScriptTarget.Latest, true, fileName.endsWith('.tsx') ? ts.ScriptKind.TSX : ts.ScriptKind.TS)
  // A block comment on the same line belongs to the previous token, so it is read as a trailing comment.
  const markedAsData = (node: ts.Node) => [
    ...ts.getLeadingCommentRanges(source, node.getFullStart()) ?? [],
    ...(ts.getTrailingCommentRanges(source, node.getFullStart()) ?? []).filter((range) => range.kind === ts.SyntaxKind.MultiLineCommentTrivia),
  ].some((range) => source.slice(range.pos, range.end).includes('i18n-data'))
  const found: UntranslatedString[] = []
  const record = (node: ts.Node, text: string) => {
    if (!JAPANESE.test(text)) return
    found.push({ file: fileName, line: file.getLineAndCharacterOfPosition(node.getStart(file)).line + 1, text: text.trim() })
  }
  const visit = (node: ts.Node) => {
    // Type positions (string literal unions) are not UI text.
    if (ts.isLiteralTypeNode(node)) return
    if (markedAsData(node)) return
    if (ts.isStringLiteral(node) || ts.isNoSubstitutionTemplateLiteral(node)) {
      if (!insideT(node)) record(node, node.text)
      return
    }
    if (ts.isTemplateExpression(node)) {
      if (!insideT(node)) record(node, [node.head.text, ...node.templateSpans.map((span) => span.literal.text)].join(''))
      node.templateSpans.forEach((span) => visit(span.expression))
      return
    }
    if (ts.isJsxText(node)) {
      record(node, node.text)
      return
    }
    ts.forEachChild(node, visit)
  }
  visit(file)
  return found
}

/** True for app sources: .tsx and .ts, not tests or type declarations. */
export function isAppSource(name: string): boolean {
  return (name.endsWith('.tsx') || name.endsWith('.ts')) && !name.endsWith('.d.ts') && !name.includes('.test.') && !name.includes('.node-test.')
}

/** The path and text of every app source under `root`. The i18n folder's own dictionaries are left out. */
function appSources(root: string): Array<{ file: string; source: string }> {
  const results: Array<{ file: string; source: string }> = []
  const walk = (dir: string) => {
    for (const entry of readdirSync(dir, { withFileTypes: true })) {
      const full = join(dir, entry.name)
      if (entry.isDirectory()) { if (full !== join(root, 'i18n')) walk(full) }
      else if (isAppSource(entry.name)) {
        results.push({ file: relative(root, full).replaceAll('\\', '/'), source: readFileSync(full, 'utf8') })
      }
    }
  }
  walk(root)
  return results
}

/** Every untranslated string in the app sources under `root`. */
export function untranslatedInTree(root: string): UntranslatedString[] {
  return appSources(root).flatMap(({ file, source }) => untranslatedInSource(file, source))
}

/** The Japanese texts one source passes to t() or tKey() as a plain literal. */
export function translationKeysInSource(fileName: string, source: string): UntranslatedString[] {
  const file = ts.createSourceFile(fileName, source, ts.ScriptTarget.Latest, true, fileName.endsWith('.tsx') ? ts.ScriptKind.TSX : ts.ScriptKind.TS)
  const found: UntranslatedString[] = []
  const visit = (node: ts.Node) => {
    if (ts.isStringLiteralLike(node) && JAPANESE.test(node.text) && insideT(node)) {
      found.push({ file: fileName, line: file.getLineAndCharacterOfPosition(node.getStart(file)).line + 1, text: node.text })
    }
    ts.forEachChild(node, visit)
  }
  visit(file)
  return found
}

/** Every Japanese text the app sources under `root` pass to t() or tKey(). */
export function translationKeysInTree(root: string): UntranslatedString[] {
  return appSources(root).flatMap(({ file, source }) => translationKeysInSource(file, source))
}
