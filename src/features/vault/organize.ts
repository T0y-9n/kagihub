import type { Environment, SpaceKind, VaultEntry } from './types'
import { isOwnerFolder } from './categories'
import { environmentLabel } from './itemKinds'
import { t } from '../../i18n/translate.ts'

/**
 * Letting an assistant tidy the vault without letting it hold the vault.
 *
 * The information boundary is the point of this module. What leaves the device is an outline:
 * titles, URLs, tags and the parent links that make up the tree. No field value, no ID, no
 * password, no secret of any kind - `buildOutline` is the only function that produces the export,
 * so there is one place to check that against.
 *
 * What comes back is a proposal, never a change. Every item is validated here against the vault
 * as it is now, a person accepts them one by one, and `applyChanges` touches nothing that was not
 * accepted. A proposal that names an entry that no longer exists, or that would move a folder
 * into itself, is rejected before it is ever shown.
 */

export const OUTLINE_VERSION = 1
export const PROPOSAL_VERSION = 1

export interface OutlineEntry {
  id: string
  parentId: string | null
  kind: 'group' | 'login'
  title: string
  url: string
  tags: string[]
  /** Where the thing being logged into actually lives. */
  environment: Environment
  /** Whether a person left a memo. The memo text stays in the vault. */
  hasDescription: boolean
  /** Whether an Auto-Type rule already exists, so the assistant does not propose a duplicate. */
  hasAutoType: boolean
}

export interface VaultOutline {
  version: typeof OUTLINE_VERSION
  space: SpaceKind
  exportedAt: string
  entries: OutlineEntry[]
}

export type OrganizeChange =
  | { op: 'set-url', id: string, url: string, reason: string }
  | { op: 'set-tags', id: string, tags: string[], reason: string }
  | { op: 'move', id: string, parentId: string | null, reason: string }
  | { op: 'note', id: string, reason: string }
  /**
   * A folder the vault does not have yet. `id` is chosen by the proposal, not by the vault, so
   * later `move` changes in the same proposal can name it as their `parentId`. The id is refused
   * unless it starts with `new:` — that prefix is what keeps a proposal from claiming an id that
   * an existing entry might one day be given.
   */
  | { op: 'create-group', id: string, parentId: string | null, title: string, reason: string }
  | { op: 'rename', id: string, title: string, reason: string }
  | { op: 'set-environment', id: string, environment: Environment, reason: string }
  | { op: 'set-description', id: string, description: string, reason: string }

export interface OrganizeProposal {
  version: typeof PROPOSAL_VERSION
  space: SpaceKind
  changes: OrganizeChange[]
}

/** A change lined up against the vault: what it would do, and whether it can be done at all. */
export interface ReviewItem {
  key: string
  change: OrganizeChange
  /**
   * The space the proposal was written for. A `create-group` has no existing entry to take this
   * from, so it has to be carried here: a folder born from a personal proposal must not land in
   * the shared document, where every other member of the space would read its name.
   */
  space: SpaceKind
  title: string
  /** The value as it stands, for the before/after the person reads. */
  before: string
  after: string
  /** Set when the change cannot be applied; such an item is shown but never accepted. */
  problem: string | null
}

const MAX_CHANGES = 2000
const MAX_TAGS = 12
const MAX_TAG_LENGTH = 24
const MAX_REASON = 200
const MAX_TITLE = 100
const MAX_DESCRIPTION = 500
/** The vault's own list, restated here so a proposal cannot invent a value the entry cannot hold. */
const ENVIRONMENTS: readonly Environment[] = ['local', 'lan', 'cloud', 'customer', 'other']
/**
 * Ids a proposal may invent, and only for `create-group`. Keeping invented ids in their own
 * namespace means a proposal can never name an id the vault already uses, or might use later.
 */
export const NEW_ID_PREFIX = 'new:'

/** The export. Only these fields ever leave the device. */
export function buildOutline(entries: VaultEntry[], space: SpaceKind, exportedAt: string): VaultOutline {
  return {
    version: OUTLINE_VERSION,
    space,
    exportedAt,
    // Non-login items stay out entirely: not even their titles or kind leave the device.
    entries: entries.filter((entry): entry is VaultEntry & { kind: OutlineEntry['kind'] } =>
      entry.space === space && (entry.kind === 'group' || entry.kind === 'login')).map((entry) => ({
      id: entry.id,
      parentId: entry.parentId,
      kind: entry.kind,
      title: entry.title,
      url: entry.url,
      tags: [...entry.tags],
      environment: entry.environment,
      hasDescription: entry.description.length > 0,
      hasAutoType: (entry.autoTypeRules?.length ?? 0) > 0,
    })),
  }
}

export class ProposalError extends Error {}

/** Strict: anything unrecognised is refused rather than ignored, because this writes to the vault. */
export function parseProposal(text: string): OrganizeProposal {
  let value: unknown
  try {
    value = JSON.parse(text)
  } catch {
    throw new ProposalError(t('提案ファイルがJSONとして読めません'))
  }
  if (!isRecord(value)) throw new ProposalError(t('提案ファイルの形式が違います'))
  if (value.version !== PROPOSAL_VERSION) throw new ProposalError(t('対応していない版です (version: {value})', { value: String(value.version) }))
  if (value.space !== 'shared' && value.space !== 'personal') throw new ProposalError(t('space は shared か personal です'))
  if (!Array.isArray(value.changes)) throw new ProposalError(t('changes が配列ではありません'))
  if (value.changes.length > MAX_CHANGES) throw new ProposalError(t('提案は一度に{MAX_CHANGES}件までです', { MAX_CHANGES }))
  return { version: PROPOSAL_VERSION, space: value.space, changes: value.changes.map(parseChange) }
}

function parseChange(raw: unknown, index: number): OrganizeChange {
  const at = t('{value}件目', { value: index + 1 })
  if (!isRecord(raw)) throw new ProposalError(t('{at}: 変更の形式が違います', { at }))
  const id = raw.id
  const reason = raw.reason
  if (typeof id !== 'string' || id.length === 0) throw new ProposalError(t('{at}: id がありません', { at }))
  if (typeof reason !== 'string' || reason.trim().length === 0) throw new ProposalError(t('{at}: reason (理由) は必須です', { at }))
  if (reason.length > MAX_REASON) throw new ProposalError(t('{at}: reason が長すぎます', { at }))
  switch (raw.op) {
    case 'set-url': {
      if (typeof raw.url !== 'string') throw new ProposalError(t('{at}: url がありません', { at }))
      return { op: 'set-url', id, url: requireHttpUrl(raw.url, at), reason }
    }
    case 'set-tags': {
      if (!Array.isArray(raw.tags)) throw new ProposalError(t('{at}: tags が配列ではありません', { at }))
      if (raw.tags.length > MAX_TAGS) throw new ProposalError(t('{at}: tags は{MAX_TAGS}件までです', { at, MAX_TAGS }))
      const tags: string[] = []
      for (const tag of raw.tags) {
        if (typeof tag !== 'string') throw new ProposalError(t('{at}: tags に文字列でないものがあります', { at }))
        const trimmed = tag.trim()
        if (trimmed.length === 0) continue
        if (trimmed.length > MAX_TAG_LENGTH) throw new ProposalError(t('{at}: タグ「{value}…」が長すぎます', { at, value: trimmed.slice(0, 12) }))
        if (!tags.includes(trimmed)) tags.push(trimmed)
      }
      return { op: 'set-tags', id, tags, reason }
    }
    case 'move': {
      const parentId = raw.parentId
      if (parentId !== null && typeof parentId !== 'string') throw new ProposalError(t('{at}: parentId が不正です', { at }))
      return { op: 'move', id, parentId, reason }
    }
    case 'create-group': {
      if (!id.startsWith(NEW_ID_PREFIX)) {
        throw new ProposalError(t('{at}: 新しいフォルダの id は「{NEW_ID_PREFIX}」で始めてください', { at, NEW_ID_PREFIX }))
      }
      const parentId = raw.parentId
      if (parentId !== null && typeof parentId !== 'string') throw new ProposalError(t('{at}: parentId が不正です', { at }))
      return { op: 'create-group', id, parentId, title: requireTitle(raw.title, at), reason }
    }
    case 'rename':
      return { op: 'rename', id, title: requireTitle(raw.title, at), reason }
    case 'set-environment': {
      if (!ENVIRONMENTS.includes(raw.environment as Environment)) {
        throw new ProposalError(t('{at}: environment は {value} のどれかです', { at, value: ENVIRONMENTS.join(' / ') }))
      }
      return { op: 'set-environment', id, environment: raw.environment as Environment, reason }
    }
    case 'set-description': {
      if (typeof raw.description !== 'string') throw new ProposalError(t('{at}: description がありません', { at }))
      const description = raw.description.trim()
      if (description.length > MAX_DESCRIPTION) throw new ProposalError(t('{at}: description が長すぎます', { at }))
      return { op: 'set-description', id, description, reason }
    }
    case 'note':
      return { op: 'note', id, reason }
    default:
      throw new ProposalError(t('{at}: 知らない操作です ({value})', { at, value: String(raw.op) }))
  }
}

/** A folder name a person will read in the tree: present, trimmed and bounded. */
function requireTitle(value: unknown, at: string): string {
  if (typeof value !== 'string') throw new ProposalError(t('{at}: title がありません', { at }))
  const trimmed = value.trim()
  if (trimmed.length === 0) throw new ProposalError(t('{at}: title が空です', { at }))
  if (trimmed.length > MAX_TITLE) throw new ProposalError(t('{at}: title が長すぎます', { at }))
  return trimmed
}

/** http/https only: a vault URL is opened by a person, and `javascript:` in one is an attack. */
function requireHttpUrl(value: string, at: string): string {
  let parsed: URL
  try {
    parsed = new URL(value)
  } catch {
    throw new ProposalError(t('{at}: URL として読めません ({value})', { at, value: value.slice(0, 40) }))
  }
  if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') throw new ProposalError(t('{at}: http か https のURLだけです', { at }))
  return parsed.toString()
}

/**
 * Line the proposal up against the vault. Anything that cannot be applied gets a `problem` and is
 * shown that way rather than dropped, so a stale proposal is visible instead of silently thinned.
 */
export function reviewChanges(entries: VaultEntry[], proposal: OrganizeProposal): ReviewItem[] {
  const byId = new Map(entries.map((entry) => [entry.id, entry]))
  // Folders the proposal creates do not exist yet, so a `move` into one has to be able to name
  // something the vault has never seen. They are only valid targets when the same proposal also
  // creates them, which is what this set records.
  const created = new Map(
    proposal.changes
      .filter((change): change is Extract<OrganizeChange, { op: 'create-group' }> => change.op === 'create-group')
      .map((change) => [change.id, change]),
  )
  const reviewed = proposal.changes.map((change, index) => {
    const entry = byId.get(change.id)
    const key = `${change.op}:${change.id}:${index}`
    if (change.op === 'create-group') {
      const parent = change.parentId === null ? null : byId.get(change.parentId) ?? created.get(change.parentId)
      const where = change.parentId === null ? t('(最上位)') : parent ? ('title' in parent ? parent.title : t('(不明)')) : t('(不明)')
      const problem = byId.has(change.id)
        ? t('その id は既に金庫にあります')
        : change.parentId !== null && !parent
          ? t('作る場所が見つかりません')
          : change.parentId === change.id
            ? t('自分自身の中には作れません')
            : newParentProblem(change.parentId, proposal.space, byId, created)
      return { key, change, title: change.title, before: t('(新しいフォルダ)'), after: where, problem }
    }
    if (!entry) return { key, change, title: t('(削除済みの項目)'), before: '', after: '', problem: t('この項目は金庫にありません') }
    if (entry.space !== proposal.space) {
      return { key, change, title: entry.title, before: '', after: '', problem: t('別の金庫の項目です') }
    }
    switch (change.op) {
      case 'set-url':
        return { key, change, title: entry.title, before: entry.url || t('(なし)'), after: change.url, problem: entry.url === change.url ? t('今と同じURLです') : null }
      case 'set-tags': {
        const before = entry.tags.join(' / ') || t('(なし)')
        const after = change.tags.join(' / ') || t('(なし)')
        return { key, change, title: entry.title, before, after, problem: before === after ? t('今と同じタグです') : null }
      }
      case 'move': {
        const pending = change.parentId === null ? undefined : created.get(change.parentId)
        const parent = change.parentId === null ? null : byId.get(change.parentId)
        const before = entry.parentId === null ? t('(最上位)') : byId.get(entry.parentId)?.title ?? t('(不明)')
        const after = change.parentId === null ? t('(最上位)') : (parent?.title ?? pending?.title ?? t('(不明)'))
        // A move into a folder this proposal creates is only sound if that folder is accepted too;
        // applyChanges enforces that, and the person sees both lines before deciding.
        const problem = moveProblem(entry, change.parentId, byId, created)
        return { key, change, title: entry.title, before, after, problem }
      }
      case 'rename':
        return {
          key, change, title: entry.title, before: entry.title, after: change.title,
          problem: entry.title === change.title ? t('今と同じ名前です') : null,
        }
      case 'set-environment':
        return {
          key, change, title: entry.title,
          before: environmentLabel(entry.environment),
          after: environmentLabel(change.environment),
          problem: entry.environment === change.environment ? t('今と同じ場所です') : null,
        }
      case 'set-description':
        return {
          key, change, title: entry.title,
          before: entry.description || t('(なし)'),
          after: change.description || t('(なし)'),
          problem: entry.description === change.description ? t('今と同じ覚え書きです') : null,
        }
      case 'note':
        return { key, change, title: entry.title, before: entry.url || t('(なし)'), after: t('(変更なし・指摘のみ)'), problem: null }
    }
  })
  // One place stamps the space, so no branch above can be the one that forgets it.
  return reviewed.map((item) => ({ ...item, space: proposal.space }))
}

type Placed = Pick<VaultEntry, 'id' | 'parentId'>

/** Walks up from `start`, meeting vault items and the folders the proposal creates alike. */
function ancestorProblem(start: string | null, itemId: string | undefined, lookup: (id: string) => Placed | undefined): string | null {
  const seen = new Set<string>()
  for (let id = start; id !== null;) {
    if (id === itemId) return t('自分の下の階層へは移動できません')
    if (seen.has(id)) return t('階層が循環しています')
    seen.add(id)
    id = lookup(id)?.parentId ?? null
  }
  return null
}

function newParentProblem(parentId: string | null, space: SpaceKind, byId: ReadonlyMap<string, VaultEntry>, created: ReadonlyMap<string, Placed>): string | null {
  const parent = parentId === null ? undefined : byId.get(parentId)
  if (parent && parent.kind !== 'group') return t('移動先がグループではありません')
  if (parent && parent.space !== space) return t('移動先が別の金庫です')
  return ancestorProblem(parentId, undefined, (id) => byId.get(id) ?? created.get(id))
}

function moveProblem(entry: VaultEntry, parentId: string | null, byId: ReadonlyMap<string, VaultEntry>, created: ReadonlyMap<string, Placed>): string | null {
  if (parentId === null) return entry.parentId === null ? t('既に最上位です') : null
  if (isOwnerFolder(entry)) return t('持ち主のフォルダーは一番上に置きます')
  if (parentId === entry.id) return t('自分自身の中には入れられません')
  const parent = byId.get(parentId)
  if (!parent && !created.has(parentId)) return t('移動先が見つかりません')
  if (parent && parent.kind !== 'group') return t('移動先がグループではありません')
  if (parent && parent.space !== entry.space) return t('移動先が別の金庫です')
  // Walking up from the destination must not meet the entry, or the branch would be cut loose.
  return ancestorProblem(parentId, entry.id, (id) => byId.get(id) ?? created.get(id))
    ?? (entry.parentId === parentId ? t('既にその場所にあります') : null)
}

export interface ApplyResult {
  entries: VaultEntry[]
  /** How many entries actually changed, for the message shown afterwards. */
  applied: number
}

/**
 * Apply only the accepted keys, and only those without a problem. `note` changes never write.
 * `updatedAt` moves for a changed entry so the sync sees it.
 * Throws a ProposalError, writing nothing, when moves that are sound one by one close a loop together.
 */
export function applyChanges(entries: VaultEntry[], items: ReviewItem[], accepted: ReadonlySet<string>, now: string): ApplyResult {
  const changesById = new Map<string, OrganizeChange[]>()
  const ownerIds = new Set(entries.filter(isOwnerFolder).map(entry => entry.id))
  for (const item of items) {
    if (item.problem || !accepted.has(item.key) || item.change.op === 'note') continue
    if (item.change.op === 'move' && item.change.parentId !== null && ownerIds.has(item.change.id)) continue
    changesById.set(item.change.id, [...(changesById.get(item.change.id) ?? []), item.change])
  }
  if (changesById.size === 0) return { entries, applied: 0 }
  // Folders first: a move accepted alongside its new parent has to find that parent already
  // present. A move or a folder whose parent was *not* accepted is dropped rather than left pointing
  // at nothing — the person declined the folder, so what they saw inside it no longer means anything.
  const knownIds = new Set(entries.map((entry) => entry.id))
  const createdIds = new Map<string, string>()
  const born: VaultEntry[] = []
  let waiting = items.flatMap((item) => !item.problem && accepted.has(item.key) && item.change.op === 'create-group'
    ? [{ change: item.change, space: item.space }] : [])
  while (waiting.length > 0) {
    // A proposal may name a parent before the line that creates it, so parents are created first.
    const ready = waiting.filter(({ change }) => change.parentId === null || createdIds.has(change.parentId) || knownIds.has(change.parentId))
    if (ready.length === 0) break
    waiting = waiting.filter((item) => !ready.includes(item))
    for (const { change, space } of ready) {
      const id = crypto.randomUUID()
      const parentId = change.parentId === null ? null : createdIds.get(change.parentId) ?? change.parentId
      createdIds.set(change.id, id)
      born.push({ id, parentId, kind: 'group', title: change.title, description: '', environment: 'other', ownerLabel: '', url: '',
        fields: [], tags: [], favorite: false, createdAt: now, updatedAt: now, space })
    }
  }
  const resolveParent = (parentId: string | null): string | null | undefined => {
    if (parentId === null) return null
    if (createdIds.has(parentId)) return createdIds.get(parentId)
    if (parentId.startsWith(NEW_ID_PREFIX)) return undefined // its folder was declined
    return parentId
  }
  const movedIds = new Set<string>()
  let changed = 0
  const next = entries.map((entry) => {
    const changes = changesById.get(entry.id)
    if (!changes) return entry
    let updated = { ...entry }
    let touched = false
    for (const change of changes) {
      if (change.op === 'set-url') { updated = { ...updated, url: change.url }; touched = true }
      if (change.op === 'set-tags') { updated = { ...updated, tags: [...change.tags] }; touched = true }
      if (change.op === 'rename') { updated = { ...updated, title: change.title }; touched = true }
      if (change.op === 'set-environment') { updated = { ...updated, environment: change.environment }; touched = true }
      if (change.op === 'set-description') { updated = { ...updated, description: change.description }; touched = true }
      if (change.op === 'move') {
        const parentId = resolveParent(change.parentId)
        if (parentId !== undefined) { updated = { ...updated, parentId }; touched = true; movedIds.add(entry.id) }
      }
    }
    if (!touched) return entry
    changed += 1
    return { ...updated, updatedAt: now }
  })
  const result = [...next, ...born]
  if (movedIds.size > 0) {
    const byId = new Map(result.map((entry) => [entry.id, entry]))
    for (const id of movedIds) {
      const problem = ancestorProblem(id, undefined, (parent) => byId.get(parent))
      if (problem) throw new ProposalError(problem)
    }
  }
  return { entries: result, applied: changed + born.length }
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
}
