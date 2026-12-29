import { mailLinkUrl } from '../../integrations/sitePage'

export type MarkdownInline =
  | { type: 'text'; value: string }
  | { type: 'strong'; children: MarkdownInline[] }
  | { type: 'emphasis'; children: MarkdownInline[] }
  | { type: 'code'; value: string }
  | { type: 'link'; href: string; children: MarkdownInline[] }

export interface MarkdownListItem {
  /** Set only for a task item (`- [ ]` / `- [x]`); the mark itself is not kept in the children. */
  checked?: boolean
  children: MarkdownInline[]
  nested: MarkdownList[]
}

export interface MarkdownList {
  type: 'list'
  ordered: boolean
  items: MarkdownListItem[]
}

export type MarkdownBlock =
  | { type: 'heading'; level: 1 | 2 | 3; children: MarkdownInline[] }
  | { type: 'paragraph'; children: MarkdownInline[] }
  | { type: 'quote'; children: MarkdownInline[] }
  | { type: 'code-block'; value: string }
  | MarkdownList

function appendText(nodes: MarkdownInline[], value: string): void {
  if (!value) return
  const previous = nodes.at(-1)
  if (previous?.type === 'text') previous.value += value
  else nodes.push({ type: 'text', value })
}

function httpUrl(value: string): string | null {
  try {
    const url = new URL(value)
    if ((url.protocol !== 'http:' && url.protocol !== 'https:') || url.username || url.password) return null
    return url.href
  } catch {
    return null
  }
}

interface MarkdownLinkMatch {
  end: number
  raw: string
  label: string
  href: string | null
}

function invalidLinkLabel(value: string): boolean {
  return value.includes('[') || value.includes(']') || value.includes('\n')
}

function markdownLinkAt(source: string, start: number): MarkdownLinkMatch | null {
  const labelEnd = source.indexOf('](', start + 1)
  if (labelEnd < 0) return null
  const label = source.slice(start + 1, labelEnd)
  if (invalidLinkLabel(label)) return null
  let depth = 1
  for (let index = labelEnd + 2; index < source.length; index += 1) {
    if (source[index] === '(') depth += 1
    if (source[index] !== ')') continue
    depth -= 1
    if (depth !== 0) continue
    const end = index + 1
    const target = source.slice(labelEnd + 2, index)
    return {
      end,
      raw: source.slice(start, end),
      label,
      href: httpUrl(target) ?? mailLinkUrl(target),
    }
  }
  return null
}

function bareUrlAt(source: string, start: number): { end: number; href: string } | null {
  const match = /^(?:https?):\/\/[^\s<]+/u.exec(source.slice(start))
  if (!match) return null
  const trimmed = match[0].replace(/[),.、。!?;:}\]]+$/u, '')
  const href = httpUrl(trimmed)
  return href ? { end: start + trimmed.length, href } : null
}

export function parseMarkdownInline(source: string): MarkdownInline[] {
  const nodes: MarkdownInline[] = []
  let index = 0
  while (index < source.length) {
    if (source[index] === '[') {
      const match = markdownLinkAt(source, index)
      if (match) {
        if (source[index - 1] === '!') appendText(nodes, match.raw)
        else if (match.href) nodes.push({ type: 'link', href: match.href, children: parseMarkdownInline(match.label) })
        else appendText(nodes, match.raw)
        index = match.end
        continue
      }
      const labelEnd = source.indexOf('](', index + 1)
      if (labelEnd >= 0 && !invalidLinkLabel(source.slice(index + 1, labelEnd))) {
        appendText(nodes, source.slice(index))
        break
      }
    }
    if (source.startsWith('http://', index) || source.startsWith('https://', index)) {
      const match = bareUrlAt(source, index)
      if (match) {
        nodes.push({ type: 'link', href: match.href, children: [{ type: 'text', value: source.slice(index, match.end) }] })
        index = match.end
        continue
      }
    }
    if (source[index] === '`') {
      const end = source.indexOf('`', index + 1)
      if (end > index + 1) {
        nodes.push({ type: 'code', value: source.slice(index + 1, end) })
        index = end + 1
        continue
      }
    }
    if (source.startsWith('**', index)) {
      const end = source.indexOf('**', index + 2)
      if (end > index + 2) {
        nodes.push({ type: 'strong', children: parseMarkdownInline(source.slice(index + 2, end)) })
        index = end + 2
        continue
      }
    }
    if (source[index] === '*' && source[index + 1] !== '*') {
      const end = source.indexOf('*', index + 1)
      if (end > index + 1) {
        nodes.push({ type: 'emphasis', children: parseMarkdownInline(source.slice(index + 1, end)) })
        index = end + 1
        continue
      }
    }
    appendText(nodes, source[index]!)
    index += 1
  }
  return nodes
}

const LIST_LINE = /^(\s*)(-|\d+\.)\s+(.+)$/u

function indentWidth(value: string): number {
  return value.replace(/\t/gu, '  ').length
}

function listLine(line: string): { indent: number; ordered: boolean; content: string } | null {
  const match = LIST_LINE.exec(line)
  return match ? { indent: indentWidth(match[1]), ordered: match[2] !== '-', content: match[3] } : null
}

function parseList(lines: string[], start: number, indent: number, ordered: boolean): { node: MarkdownList; next: number } {
  const items: MarkdownListItem[] = []
  let index = start
  while (index < lines.length) {
    const current = listLine(lines[index]!)
    if (!current || current.indent !== indent || current.ordered !== ordered) break
    // A task mark needs a space after `]` and some text, as in GitHub's task lists; otherwise it stays text.
    const task = /^\[([ xX])\]\s+(\S.*)$/u.exec(current.content)
    const item: MarkdownListItem = task
      ? { checked: task[1] !== ' ', children: parseMarkdownInline(task[2]), nested: [] }
      : { children: parseMarkdownInline(current.content), nested: [] }
    index += 1
    while (index < lines.length) {
      const nested = listLine(lines[index]!)
      if (nested && nested.indent > indent) {
        const parsed = parseList(lines, index, nested.indent, nested.ordered)
        item.nested.push(parsed.node)
        index = parsed.next
        continue
      }
      const continuation = lines[index]!
      const leading = /^\s*/u.exec(continuation)?.[0] ?? ''
      if (!nested && continuation.trim() && indentWidth(leading) > indent) {
        appendText(item.children, '\n')
        for (const node of parseMarkdownInline(continuation.trim())) {
          if (node.type === 'text') appendText(item.children, node.value)
          else item.children.push(node)
        }
        index += 1
        continue
      }
      break
    }
    items.push(item)
  }
  return { node: { type: 'list', ordered, items }, next: index }
}

function startsBlock(line: string): boolean {
  return /^#{1,3}\s+/u.test(line) || /^>/u.test(line) || /^```/u.test(line) || listLine(line) !== null
}

export function parseMarkdown(source: string): MarkdownBlock[] {
  const lines = source.replace(/\r\n?/gu, '\n').split('\n')
  const blocks: MarkdownBlock[] = []
  let index = 0
  while (index < lines.length) {
    const line = lines[index]!
    if (!line.trim()) { index += 1; continue }
    const heading = /^(#{1,3})\s+(.+)$/u.exec(line)
    if (heading) {
      blocks.push({ type: 'heading', level: heading[1].length as 1 | 2 | 3, children: parseMarkdownInline(heading[2]) })
      index += 1
      continue
    }
    if (/^```/u.test(line)) {
      const body: string[] = []
      index += 1
      while (index < lines.length && lines[index]!.trim() !== '```') { body.push(lines[index]!); index += 1 }
      if (index < lines.length) index += 1
      blocks.push({ type: 'code-block', value: body.join('\n') })
      continue
    }
    const firstListLine = listLine(line)
    if (firstListLine) {
      const parsed = parseList(lines, index, firstListLine.indent, firstListLine.ordered)
      blocks.push(parsed.node)
      index = parsed.next
      continue
    }
    if (/^>/u.test(line)) {
      const quote: string[] = []
      while (index < lines.length && /^>/u.test(lines[index]!)) {
        quote.push(lines[index]!.replace(/^> ?/u, ''))
        index += 1
      }
      blocks.push({ type: 'quote', children: parseMarkdownInline(quote.join('\n')) })
      continue
    }
    const paragraph = [line]
    index += 1
    while (index < lines.length && lines[index]!.trim() && !startsBlock(lines[index]!)) {
      paragraph.push(lines[index]!)
      index += 1
    }
    blocks.push({ type: 'paragraph', children: parseMarkdownInline(paragraph.join('\n')) })
  }
  return blocks
}
