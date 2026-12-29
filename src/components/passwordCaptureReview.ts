import { applyPasswordCapture, classifyPasswordCapture, type PasswordCaptureDecision, type PasswordCaptureCandidate } from '../features/vault/passwordCapture.ts'
import { displayPath, type SpaceKind, type VaultEntry } from '../features/vault/types.ts'
import { t } from '../i18n/translate.ts'

export type CaptureDecision = PasswordCaptureDecision & { space: SpaceKind }

type WithoutSiteAcceptance<T> = T extends unknown ? Omit<T, 'siteAccepted'> : never
export type CaptureDecisionSelection = WithoutSiteAcceptance<CaptureDecision>

export function confirmedCaptureDecision(selection: CaptureDecisionSelection | null, verifiedResult: boolean): CaptureDecision | null {
  return selection && verifiedResult ? { ...selection, siteAccepted: true } : null
}

interface CaptureSpaceSnapshot { revision: number; envelope: unknown }

function sameCaptureSpaceSnapshot(left: CaptureSpaceSnapshot, right: CaptureSpaceSnapshot): boolean {
  return left.revision === right.revision && JSON.stringify(left.envelope) === JSON.stringify(right.envelope)
}

export function canApplyCaptureSpaceSnapshot(base: CaptureSpaceSnapshot, current: CaptureSpaceSnapshot, latest: CaptureSpaceSnapshot): boolean {
  return sameCaptureSpaceSnapshot(current, base) && !sameCaptureSpaceSnapshot(latest, base)
}

export interface CaptureOption {
  id: string
  title: string
  path: string
  disambiguator?: string
  space: SpaceKind
  kind: 'mark-used' | 'replace-password'
}

export interface CaptureReview {
  id: string
  origin: string
  expiresAt: number
  accountHint: string
  spaces: SpaceKind[]
  folders: { id: string; title: string; space: SpaceKind; suggested?: boolean }[]
  options: CaptureOption[]
  allowCreate: boolean
  siteKnown: boolean
}

function accountHint({ username, password }: PasswordCaptureCandidate): string {
  if (!username) return t('入力なし')
  if (username.includes(password)) return t('非表示')

  const segmenter = new Intl.Segmenter(undefined, { granularity: 'grapheme' })
  function mask(part: string): string {
    const letters = Array.from(segmenter.segment(part), item => item.segment)
    return letters.length < 3 ? '•••' : letters[0] + '•••' + letters.at(-1)
  }
  const at = username.lastIndexOf('@')
  const hint = at > 0 && at < username.length - 1
    ? mask(username.slice(0, at)) + '@' + mask(username.slice(at + 1))
    : mask(username)
  return hint === username || hint.includes(password) ? t('非表示') : hint
}

export async function prepareCaptureReview(
  candidate: PasswordCaptureCandidate, entries: VaultEntry[], spaces: SpaceKind[], signal?: AbortSignal,
): Promise<CaptureReview> {
  signal?.throwIfAborted()
  const result = await classifyPasswordCapture(candidate, entries)
  signal?.throwIfAborted()
  if (result.kind === 'expired' || result.kind === 'invalid') throw new Error(t('候補を確認できません。'))
  function displayLabel(label: string) {
    return [candidate.username, candidate.password].some(value => value && label.includes(value)) ? t('登録した項目') : label
  }
  const ids = result.kind === 'ambiguous' ? result.entryIds : 'entryId' in result ? [result.entryId] : []
  const options: CaptureOption[] = []
  for (const entry of entries.filter(item => ids.includes(item.id))) {
    if (!candidate.username || !spaces.includes(entry.space)) continue
    const id = entry.id
    const match = await classifyPasswordCapture(candidate, [entry])
    signal?.throwIfAborted()
    if (match.kind === 'same-credential' || match.kind === 'password-changed') {
      const sameParentSiblings = entries.filter(item => item.kind === 'login' && item.space === entry.space &&
        item.parentId === entry.parentId && item.title === entry.title)
      options.push({ id, title: displayLabel(entry.title),
        path: displayLabel(entry.parentId
          ? displayPath(entries.filter(item => item.space === entry.space), entry.parentId)
          : t('一番上')),
        disambiguator: sameParentSiblings.length > 1 ? id.slice(-8) : '', space: entry.space,
        kind: match.kind === 'same-credential' ? 'mark-used' : 'replace-password' })
    }
  }
  return {
    id: candidate.id, origin: candidate.origin, expiresAt: candidate.expiresAt, accountHint: accountHint(candidate), spaces, options,
    allowCreate: result.kind === 'new-account' || result.kind === 'new-site', siteKnown: result.siteAlreadyRegistered,
    folders: entries.filter(entry => entry.kind === 'group' && spaces.includes(entry.space))
      .map(entry => ({ id: entry.id, title: displayLabel(displayPath(entries.filter(item => item.space === entry.space), entry.id)), space: entry.space })),
  }
}

export async function applyReviewedCapture(entries: VaultEntry[], candidate: PasswordCaptureCandidate, decision: CaptureDecision) {
  if (decision.kind === 'create') return applyPasswordCapture(entries, candidate, decision)
  const target = entries.filter(entry => entry.space === decision.space && entry.id === decision.entryId)
  if (target.length !== 1) return null
  const changed = await applyPasswordCapture(target, candidate, decision)
  return changed ? entries.map(entry => entry === target[0] ? changed[0]! : entry) : null
}

export class CaptureConfirmations {
  private inProgress = new Map<string, Promise<void>>()
  private saved = new Map<string, number>()

  commit(id: string, expiresAt: number, write: () => Promise<void>, acknowledge: () => Promise<void>): Promise<void> {
    const now = Date.now()
    for (const [key, until] of this.saved) if (until <= now) this.saved.delete(key)
    if (expiresAt <= now) return Promise.reject(new Error(t('候補の確認期限が切れました。')))
    const pending = this.inProgress.get(id)
    if (pending) return pending
    const task = Promise.resolve().then(async () => {
      if (!this.saved.has(id)) {
        await write()
        this.saved.set(id, expiresAt)
      }
      await acknowledge()
    }).finally(() => this.inProgress.delete(id))
    this.inProgress.set(id, task)
    return task
  }

  wasSaved(id: string): boolean {
    return this.saved.has(id)
  }
}
