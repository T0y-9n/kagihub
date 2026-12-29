import { useEffect, useRef, useState, type RefObject } from 'react'
import { createPortal } from 'react-dom'
import { getCurrentWindow } from '@tauri-apps/api/window'
import { answerDesktopPasswordCapture, pullDesktopPasswordCapture } from '../features/browserExtension/desktopPasswordCaptureInbox'
import type { PasswordCaptureCandidate } from '../features/vault/passwordCapture'
import type { SpaceKind, VaultEntry } from '../features/vault/types'
import { saveLocalVault, type VaultSession } from '../storage/vaultPersistence'
import { applyReviewedCapture, prepareCaptureReview, type CaptureDecision, type CaptureReview } from './passwordCaptureReview'
import { PasswordCaptureDialog } from './PasswordCaptureDialog'
import { t } from '../i18n/index.ts'

interface Snapshot { session: VaultSession; entries: VaultEntry[] }
interface Props extends Snapshot {
  lifetime: RefObject<AbortController | null>
  current: () => Snapshot | null
  onSaved: (base: Snapshot, session: VaultSession, entries: VaultEntry[]) => void
  notify: (message: string) => void
}
interface Pending { requestId: string; candidate: PasswordCaptureCandidate; base: Snapshot; review: CaptureReview }

function writableSpaces(session: VaultSession): SpaceKind[] {
  return (['personal', 'shared'] as const).filter(space => {
    const state = session[space]
    return state.dek.length === 32 && state.dek.some(byte => byte !== 0) &&
      (space !== 'shared' || (session.identity.role === 'owner' && session.identity.ownerUserId === session.identity.userId))
  })
}

export function DesktopPasswordCaptureInbox({ session, entries, lifetime, current, onSaved, notify }: Props) {
  const [pending, setPending] = useState<Pending | null>(null)
  const [busy, setBusy] = useState(false)
  const activeRequest = useRef('')
  useEffect(() => {
    let stopped = false
    let running = false
    const poll = async () => {
      if (stopped || running || pending) return
      running = true
      try {
        const item = await pullDesktopPasswordCapture()
        const base = current()
        if (!item || !base || stopped || activeRequest.current === item.requestId) return
        activeRequest.current = item.requestId
        const review = await prepareCaptureReview(item.candidate, base.entries, writableSpaces(base.session), lifetime.current?.signal)
        if (!stopped) setPending({ requestId: item.requestId, candidate: item.candidate, base, review })
        if (!stopped) {
          // The person pressed generate in the browser, so this window is usually behind it; bring it up.
          const main = getCurrentWindow()
          await main.unminimize().catch(() => undefined)
          await main.setFocus().catch(() => undefined)
        }
      } catch { if (!stopped) notify(t('ブラウザから届いた保存候補を確認できませんでした。')) }
      finally { running = false }
    }
    void poll()
    const timer = setInterval(() => void poll(), 500)
    return () => { stopped = true; clearInterval(timer) }
  }, [current, lifetime, notify, pending, session, entries])

  async function confirm(decision: CaptureDecision) {
    if (!pending || busy) return
    setBusy(true)
    try {
      const latest = current()
      if (!latest) throw Error('VAULT_LOCKED')
      if (latest.session !== pending.base.session || latest.entries !== pending.base.entries) {
        // The vault changed while the choice was open: offer the same candidate again against the current vault.
        const review = await prepareCaptureReview(pending.candidate, latest.entries, writableSpaces(latest.session), lifetime.current?.signal)
        setPending({ ...pending, base: latest, review })
        notify(t('金庫の内容が変わったため、保存先を選び直してください。'))
        return
      }
      const next = await applyReviewedCapture(pending.base.entries, pending.candidate, decision)
      const target = decision.space
      if (!next || !writableSpaces(pending.base.session).includes(target)) throw Error('INVALID_TARGET')
      // Saving is tied to the unlock: if the vault locked meanwhile there is no signal and nothing is written.
      const signal = lifetime.current?.signal
      if (!signal) throw Error('VAULT_LOCKED')
      const saved = await saveLocalVault(next, pending.base.session, undefined, undefined, { space: target, signal, expectedRevision: pending.base.session[target].revision })
      onSaved(pending.base, saved, next)
      // Saved already: failing to tell the browser must not look like a failed save.
      setPending(null)
      notify(t('端末内の金庫に保存しました。'))
      await answerDesktopPasswordCapture(pending.requestId, 'accepted').catch(() => undefined)
    } catch { notify(t('保存できませんでした。金庫の内容を確認して選び直してください。')) }
    finally { setBusy(false) }
  }

  async function discard() {
    if (!pending || busy) return
    setBusy(true)
    try { await answerDesktopPasswordCapture(pending.requestId, 'discarded'); setPending(null); notify(t('候補を破棄しました。金庫には保存していません。')) }
    catch { notify(t('候補を破棄できませんでした。')) }
    finally { setBusy(false) }
  }

  if (!pending) return null
  return createPortal(<PasswordCaptureDialog key={[pending.review.expiresAt, pending.base.session.personal.revision, pending.base.session.shared.revision].join(':')} review={pending.review} entries={entries} busy={busy}
    onConfirm={decision => void confirm(decision)} onClose={() => void discard()} />, document.body)
}
