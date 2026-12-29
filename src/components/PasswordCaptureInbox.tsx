import { useEffect, useMemo, useRef, useState, type RefObject } from 'react'
import { createPortal } from 'react-dom'
import type { PasswordCaptureEnvelope } from '../../extension/password-capture-envelope.js'
import { createPasswordCaptureSession, createPasswordCaptureVaultBinding, decryptPasswordCaptureEnvelope, type PasswordCaptureSession } from '../features/vault/passwordCaptureCrypto'
import type { SpaceKind, VaultEntry } from '../features/vault/types'
import { acknowledgePasswordCapture, acknowledgePasswordCaptureLossNotice, discardPasswordCaptureCandidate, getPasswordCaptureLossNotice, listPasswordCaptureNotices, openPasswordCapture, PasswordCaptureSessionBusyError, PasswordCaptureSessionLostError, registerPasswordCaptureKey, type CaptureNotice } from '../integrations/browserExtension'
import { decryptVaultEnvelope } from '../core'
import { indexedDbEncryptedVaultStore, LocalVaultWriteConflict } from '../storage/encryptedVaultStore'
import { saveLocalVault, viewEntriesFromDocument, type VaultSession } from '../storage/vaultPersistence'
import { passwordCaptureLossNoticeAckFailureOutcome, passwordCaptureRestartLossNotice, preparePasswordCaptureLossNoticeAcknowledgement } from '../features/vault/passwordCapture'
import { applyReviewedCapture, CaptureConfirmations, prepareCaptureReview, type CaptureDecision, type CaptureReview } from './passwordCaptureReview'
import { PasswordCaptureDialog } from './PasswordCaptureDialog'
import { getFormatLocale, t } from '../i18n/index.ts'

function writableCaptureSpaces(session: VaultSession): SpaceKind[] {
  return (['personal', 'shared'] as const).filter(space => {
    const state = session[space]
    if (space === 'shared' && (session.identity.role !== 'owner' || session.identity.ownerUserId !== session.identity.userId)) return false
    return state.dek.length === 32 && state.dek.some(byte => byte !== 0) &&
      state.envelope.spaceId === session.identity.spaceIds[space] &&
      state.envelope.wrappedKeys.some(key => key.recipientType === 'user' && key.recipientId === session.identity.userId)
  })
}

interface Snapshot { session: VaultSession; entries: VaultEntry[] }
interface Props extends Snapshot {
  extensionId: string
  resumeRevision: number
  lifetime: RefObject<AbortController | null>
  current: () => Snapshot | null
  onSaved: (base: Snapshot, session: VaultSession, entries: VaultEntry[]) => void
  onReconnect: () => void
  notify: (message: string) => void
}
interface Selection {
  view: CaptureReview
  envelope: PasswordCaptureEnvelope
  notice: CaptureNotice
  base: Snapshot
  lease: AbortController
}
interface PendingLossNotice {
  id: string
  sessionId: string
  vaultBinding: string
  message: string
}

export function PasswordCaptureInbox({ session, entries, extensionId, resumeRevision, lifetime, current, onSaved, onReconnect, notify }: Props) {
  const personalSpaceId = session.identity.spaceIds.personal
  const sharedSpaceId = session.identity.spaceIds.shared
  const personalVaultId = session.personal.envelope.vaultId
  const sharedVaultId = session.shared.envelope.vaultId
  const vaultBindingSource = useMemo(() => ({
    identity: { spaceIds: { personal: personalSpaceId, shared: sharedSpaceId } },
    personal: { envelope: { vaultId: personalVaultId } },
    shared: { envelope: { vaultId: sharedVaultId } },
  }), [personalSpaceId, sharedSpaceId, personalVaultId, sharedVaultId])
  const key = useRef<PasswordCaptureSession | null>(null)
  const vaultBinding = useRef<string | null>(null)
  const resumeRegistration = useRef<(() => void) | null>(null)
  const previousResumeRevision = useRef(resumeRevision)
  const selected = useRef<Selection | null>(null)
  const [choosing, setChoosing] = useState(false)
  const visibleNotices = useRef<CaptureNotice[]>([])
  const [review, setReview] = useState<CaptureReview | null>(null)
  const [inbox, setInbox] = useState<CaptureNotice[]>([])
  const [lossNotice, setLossNotice] = useState<PendingLossNotice | null>(null)
  const pendingLossNotice = useRef<PendingLossNotice | null>(null)
  const [lossNoticeBusy, setLossNoticeBusy] = useState(false)
  const [lossNoticeError, setLossNoticeError] = useState('')
  const [sessionLost, setSessionLost] = useState(false)
  const [busy, setBusy] = useState(false)
  const handling = useRef(false)
  const ledger = useRef(new CaptureConfirmations())
  const dismissed = useRef(new Set<string>())

  function close() {
    selected.current?.lease.abort()
    selected.current = null
    setReview(null)
  }

  useEffect(() => {
    const controller = new AbortController()
    lifetime.current = controller
    let expiresAt = 0
    let running = false
    let registrationRetryAt = 0
    let registrationBlocked = false
    let registrationResumePending = false
    let ownerBusyNotified = false
    key.current = null
    ledger.current = new CaptureConfirmations()
    dismissed.current.clear()
    setSessionLost(false)
    setInbox([])
    close()
    const refresh = async () => {
      if (running || controller.signal.aborted) return
      running = true
      try {
        if (!key.current || expiresAt <= Date.now()) {
          if (registrationBlocked || Date.now() < registrationRetryAt) return
          visibleNotices.current = []
          close()
          key.current = null
          setInbox([])
          const generated = await createPasswordCaptureSession()
          controller.signal.throwIfAborted()
          const binding = await createPasswordCaptureVaultBinding(vaultBindingSource)
          const registration = await registerPasswordCaptureKey(extensionId, generated, binding)
          controller.signal.throwIfAborted()
          vaultBinding.current = binding
          expiresAt = registration.expiresAt
          registrationRetryAt = 0
          ownerBusyNotified = false
          setSessionLost(false)
          key.current = generated
        }
        const activeKey = key.current
        const available = await listPasswordCaptureNotices(extensionId, activeKey.id)
        controller.signal.throwIfAborted()
        const activeVaultBinding = vaultBinding.current
        if (!activeVaultBinding) throw new Error(t('金庫の接続を確認できません。'))
        const lossNotice = await getPasswordCaptureLossNotice(extensionId, activeKey.id, activeVaultBinding)
        controller.signal.throwIfAborted()
        if (!lossNotice) {
          pendingLossNotice.current = null
          setLossNotice(null)
        } else {
          const message = passwordCaptureRestartLossNotice(lossNotice.discardedCount, lossNotice.lostLockedCount)
          if (!message) throw new Error(t('保存候補の状態を確認できませんでした。'))
          const pending = { ...lossNotice, sessionId: activeKey.id, message }
          const previousLossNotice = pendingLossNotice.current
          if (!previousLossNotice || previousLossNotice.id !== pending.id || previousLossNotice.message !== message ||
            previousLossNotice.sessionId !== pending.sessionId || previousLossNotice.vaultBinding !== pending.vaultBinding) {
            pendingLossNotice.current = pending
            setLossNotice(pending)
            setLossNoticeError('')
          }
        }
        const selectedItem = selected.current
        if (selectedItem && !available.some(item => item.id === selectedItem.view.id && item.origin === selectedItem.notice.origin && item.expiresAt === selectedItem.notice.expiresAt)) close()
        if (visibleNotices.current.some(previous => !available.some(row => row.id === previous.id) &&
          !dismissed.current.has(previous.id) && !ledger.current.wasSaved(previous.id) && !handling.current)) {
          notify(t('期限または送信元が変わり、候補を確認できなくなりました。金庫の登録状態をご確認ください。'))
        }
        visibleNotices.current = available
        for (const id of dismissed.current) if (!available.some(item => item.id === id)) dismissed.current.delete(id)
        for (const item of available) if (ledger.current.wasSaved(item.id)) {
          await acknowledgePasswordCapture(extensionId, activeKey.id, item.id).catch(() => {})
        }
        controller.signal.throwIfAborted()
        setInbox(available.filter(item => !dismissed.current.has(item.id) && !ledger.current.wasSaved(item.id)))
      } catch (error) {
        if (!controller.signal.aborted) {
          if (error instanceof PasswordCaptureSessionLostError) {
            setSessionLost(true)
            if (visibleNotices.current.length) notify(error.message)
            key.current = null
            expiresAt = 0
            registrationBlocked = true
            ownerBusyNotified = false
          } else if (error instanceof PasswordCaptureSessionBusyError) {
            registrationRetryAt = Date.now() + 30_000
            key.current = null
            expiresAt = 0
            if (!ownerBusyNotified) {
              notify(error.message)
              ownerBusyNotified = true
            }
          } else if (visibleNotices.current.length) notify(t('拡張との接続を確認できないため、候補の確認を閉じました。'))
          visibleNotices.current = []
          close()
          setInbox([])
        }
      } finally {
        running = false
        if (registrationResumePending && !controller.signal.aborted) {
          registrationResumePending = false
          if (registrationBlocked) {
            registrationBlocked = false
            registrationRetryAt = 0
            key.current = null
            expiresAt = 0
            visibleNotices.current = []
            close()
            setInbox([])
            ownerBusyNotified = false
            void refresh()
          }
        }
      }
    }
    const resume = () => {
      if (controller.signal.aborted) return
      if (running) {
        registrationResumePending = true
        return
      }
      if (!registrationBlocked) return
      registrationBlocked = false
      registrationRetryAt = 0
      key.current = null
      expiresAt = 0
      visibleNotices.current = []
      close()
      setInbox([])
      ownerBusyNotified = false
      void refresh()
    }
    resumeRegistration.current = resume
    void refresh()
    const timer = window.setInterval(() => void refresh(), 2500)
    window.addEventListener('focus', refresh)
    return () => {
      controller.abort()
      if (resumeRegistration.current === resume) resumeRegistration.current = null
      if (lifetime.current === controller) lifetime.current = null
      key.current = null
      selected.current?.lease.abort()
      selected.current = null
      window.clearInterval(timer)
      window.removeEventListener('focus', refresh)
    }
  }, [extensionId, lifetime, notify, session.personal.dek, session.shared.dek, vaultBindingSource])

  useEffect(() => {
    if (previousResumeRevision.current === resumeRevision) return
    previousResumeRevision.current = resumeRevision
    resumeRegistration.current?.()
  }, [resumeRevision])

  useEffect(() => {
    if (!review) return
    const timer = window.setTimeout(close, Math.max(0, review.expiresAt - Date.now()))
    return () => window.clearTimeout(timer)
  }, [review])

  useEffect(() => {
    const item = selected.current
    if (item && (item.base.entries !== entries || item.base.session !== session)) {
      close()
    }
  }, [entries, session])

  async function confirmLossNotice(displayed: PendingLossNotice | null) {
    const pending = pendingLossNotice.current
    const activeKey = key.current
    if (!pending || lossNoticeBusy) return
    if (!activeKey) {
      setLossNoticeError(t('拡張との接続が切れています。再接続してから通知を確認してください。'))
      return
    }
    const acknowledgement = preparePasswordCaptureLossNoticeAcknowledgement(displayed, pending, activeKey.id, vaultBinding.current)
    if (!acknowledgement) {
      setLossNoticeError(t('通知の内容または金庫の接続が更新されました。最新の通知を読み込んでいます。'))
      return
    }
    const isStillDisplayed = () => {
      const displayed = pendingLossNotice.current
      return displayed?.id === pending.id && displayed.sessionId === pending.sessionId && displayed.vaultBinding === pending.vaultBinding &&
      key.current?.id === pending.sessionId && vaultBinding.current === pending.vaultBinding
    }
    const refreshAfterUnconfirmedAck = async () => {
      try {
        const latest = await getPasswordCaptureLossNotice(extensionId, acknowledgement.sessionId, acknowledgement.vaultBinding)
        if (!isStillDisplayed()) return
        const outcome = passwordCaptureLossNoticeAckFailureOutcome(pending.id, latest)
        if (outcome.kind === 'acknowledged') {
          pendingLossNotice.current = null
          setLossNotice(null)
          setLossNoticeError(t('確認済みであることを再確認しました。'))
        } else if (outcome.kind === 'still-pending') {
          setLossNoticeError(t('通知は未確認のままです。接続を確かめて再度確認してください。'))
        } else {
          const message = passwordCaptureRestartLossNotice(outcome.notice.discardedCount, outcome.notice.lostLockedCount)
          if (!message) throw new Error(t('保存候補の状態を確認できませんでした。'))
          const refreshed = { ...outcome.notice, sessionId: activeKey.id, message }
          pendingLossNotice.current = refreshed
          setLossNotice(refreshed)
          setLossNoticeError(t('通知の内容が更新されました。最新の件数を確認してください。'))
        }
      } catch {
        if (isStillDisplayed()) setLossNoticeError(t('確認結果を読み取れません。接続を確認してから、通知の状態を再確認してください。'))
      }
    }
    setLossNoticeBusy(true)
    setLossNoticeError('')
    try {
      const acknowledged = await acknowledgePasswordCaptureLossNotice(extensionId,
        acknowledgement.sessionId, acknowledgement.vaultBinding, acknowledgement.noticeId)
      if (!acknowledged) {
        await refreshAfterUnconfirmedAck()
      } else if (pendingLossNotice.current?.id === pending.id) {
        pendingLossNotice.current = null
        setLossNotice(null)
      }
    } catch {
      await refreshAfterUnconfirmedAck()
    } finally {
      setLossNoticeBusy(false)
    }
  }

  async function open(notice: CaptureNotice) {
    const activeKey = key.current, activeLifetime = lifetime.current
    const base = current()
    if (!activeKey || !activeLifetime || !base || handling.current) return
    handling.current = true
    setBusy(true)
    try {
      const envelope = await openPasswordCapture(extensionId, notice)
      activeLifetime.signal.throwIfAborted()
      const candidate = await decryptPasswordCaptureEnvelope(envelope, activeKey).catch(() => null)
      activeLifetime.signal.throwIfAborted()
      if (!candidate || candidate.origin !== notice.origin) {
        try {
          await discardPasswordCaptureCandidate(extensionId, notice)
          dismissed.current.add(notice.id)
          setInbox(rows => rows.filter(row => row.id !== notice.id))
          if (!activeLifetime.signal.aborted) notify(t('候補を復号して送信元を確認できなかったため、拡張の一時候補から削除しました。金庫へは保存していません。'))
        } catch {
          if (activeLifetime.signal.aborted) throw Error()
          try {
            const remaining = await listPasswordCaptureNotices(extensionId, activeKey.id)
            activeLifetime.signal.throwIfAborted()
            if (!remaining.some(row => row.id === notice.id)) {
              dismissed.current.add(notice.id)
              setInbox(rows => rows.filter(row => row.id !== notice.id))
              notify(t('候補を復号できませんでした。拡張の一覧に現在表示されていないことを確認しました。金庫へは保存していません。'))
            } else {
              notify(t('候補を復号できませんでした。金庫へは保存していません。候補は拡張に残っています。'))
            }
          } catch {
            if (!activeLifetime.signal.aborted) notify(t('候補を復号できませんでした。金庫へは保存していません。拡張の削除結果を確認できないため、一覧を再確認してください。'))
          }
        }
        return
      }
      const view = await prepareCaptureReview(candidate, base.entries, writableCaptureSpaces(base.session), activeLifetime.signal)
      activeLifetime.signal.throwIfAborted()
      const latest = current()
      if (key.current !== activeKey || Date.now() >= view.expiresAt || latest?.entries !== base.entries || latest.session !== base.session) throw Error()
      selected.current = { view, base, envelope, notice, lease: new AbortController() }
      setChoosing(false)
      setReview(view)
    } catch { if (!activeLifetime.signal.aborted) notify(t('候補を確認できません。保存候補を選び直してください。')) }
    finally { handling.current = false; setBusy(false) }
  }

  async function confirm(decision: CaptureDecision) {
    const item = selected.current, activeKey = key.current, activeLifetime = lifetime.current
    if (handling.current || !item || !activeKey || !activeLifetime) return
    handling.current = true
    setBusy(true)
    const { view, base, envelope, lease } = item
    const signal = AbortSignal.any([activeLifetime.signal, lease.signal, AbortSignal.timeout(Math.max(0, view.expiresAt - Date.now()))])
    const check = () => {
      signal.throwIfAborted()
      const latest = current()
      if (!latest || latest.entries !== base.entries || latest.session !== base.session || key.current !== activeKey || Date.now() >= view.expiresAt) throw Error()
    }
    const confirmations = ledger.current
    try {
      await confirmations.commit(view.id, view.expiresAt, async () => {
        check()
        const latest = await openPasswordCapture(extensionId, item.notice)
        check()
        if (latest.ciphertext !== envelope.ciphertext) throw Error()
        const candidate = await decryptPasswordCaptureEnvelope(envelope, activeKey)
        check()
        const option = decision.kind === 'create' ? null : view.options.find(row => row.id === decision.entryId && row.space === decision.space && row.kind === decision.kind)
        const target = decision.kind === 'create' && view.allowCreate ? decision.space : option?.space
        if (!target || !writableCaptureSpaces(base.session).includes(target)) throw Error()
        const next = await applyReviewedCapture(base.entries, candidate, decision)
        check()
        if (!next) throw Error()
        const saved = await saveLocalVault(next, base.session, undefined, undefined, { space: target, signal, expectedRevision: base.session[target].revision })
        onSaved(base, saved, next)
      }, () => acknowledgePasswordCapture(extensionId, activeKey.id, view.id))
      if (!activeLifetime.signal.aborted) notify(t('端末内の金庫に保存しました。'))
    } catch (error) {
      if (error instanceof LocalVaultWriteConflict && !activeLifetime.signal.aborted) {
        try {
          const space = decision.space
          const record = await indexedDbEncryptedVaultStore.get(base.session.identity.spaceIds[space])
          check()
          if (!record || record.envelope.vaultId !== base.session[space].envelope.vaultId) throw Error()
          const document = await decryptVaultEnvelope(record.envelope, base.session[space].dek)
          check()
          const nextSession = { ...base.session, [space]: { ...base.session[space], revision: record.revision, envelope: record.envelope } }
          if (!writableCaptureSpaces(nextSession).includes(space)) throw Error()
          const nextEntries = [...base.entries.filter(row => row.space !== space), ...viewEntriesFromDocument(document, space)]
          onSaved(base, nextSession, nextEntries)
          notify(t('別の操作で金庫が更新されました。最新の項目から保存先を選び直してください。'))
        } catch {
          if (!activeLifetime.signal.aborted) notify(t('金庫の最新版を確認できません。金庫を開き直して、サイトへの送信からやり直してください。'))
        }
      } else if (!activeLifetime.signal.aborted) notify(confirmations.wasSaved(view.id)
        ? t('金庫に保存しました。拡張への通知を再試行します。')
        : t('保存できませんでした。金庫と候補を確認して選び直してください。'))
    } finally {
      if (confirmations.wasSaved(view.id)) setInbox(items => items.filter(row => row.id !== view.id))
      close()
      handling.current = false
      setBusy(false)
    }
  }

  async function discard() {
    const item = selected.current, activeLifetime = lifetime.current
    if (handling.current || !item || !activeLifetime) return
    handling.current = true
    setBusy(true)
    try {
      await discardPasswordCaptureCandidate(extensionId, item.notice)
      activeLifetime.signal.throwIfAborted()
      dismissed.current.add(item.view.id)
      setInbox(rows => rows.filter(row => row.id !== item.view.id))
      close()
      setChoosing(true)
      notify(t('候補を破棄しました。金庫には保存していません。'))
    } catch {
      if (!activeLifetime.signal.aborted) notify(t('候補を破棄できませんでした。金庫には保存していません。候補が一覧に残っているか確認してください。'))
    } finally {
      handling.current = false
      setBusy(false)
    }
  }

  const lossNoticePortal = lossNotice && createPortal(<aside className="capture-loss-notice" role="alert" aria-label={t('保存候補の未保存通知')}>
    <div><strong>{t('保存候補の状態を確認してください')}</strong><p>{lossNotice.message}</p>
      {!key.current && <p>{t('拡張との接続が切れています。再接続すると通知を確認できます。')}</p>}
      {lossNoticeError && <p className="error">{lossNoticeError}</p>}</div>
    <button type="button" disabled={lossNoticeBusy || !key.current} onClick={() => void confirmLossNotice(lossNotice)}>
      {lossNoticeBusy ? t('確認中…') : !key.current ? t('再接続後に確認') : t('確認して閉じる')}
    </button>
  </aside>, document.body)
  if (review) return <>{lossNoticePortal}{createPortal(<PasswordCaptureDialog review={review} entries={entries} busy={busy} onConfirm={decision => void confirm(decision)}
    onDiscard={() => void discard()} onClose={() => { close(); setChoosing(true) }} />, document.body)}</>
  if (!inbox.length && sessionLost) return <>{lossNoticePortal}<button className="topbar-button" type="button" onClick={onReconnect}
    aria-label={t('保存候補の確認は停止しています。ブラウザ拡張を再接続します')}
    title={t('保存候補の確認が停止しています。再開するにはブラウザ自動入力から拡張を再接続してください。')}>{t('接続切れ・再接続')}</button></>
  if (!inbox.length) return lossNoticePortal
  if (choosing) return <>{lossNoticePortal}{createPortal(<div className="modal-backdrop"><section className="modal" role="dialog" aria-modal="true" aria-labelledby="capture-sites">
    <h2 id="capture-sites">{t('保存候補のサイトを選択')}</h2>
    <p>{t('選んだサイトの候補をこの金庫で開きます。')}</p>
    {inbox.map(notice => <button key={notice.id} type="button" className="secondary" disabled={busy} onClick={() => void open(notice)}>
      {t('{origin}（{value} まで）の候補を確認', { origin: notice.origin, value: new Date(notice.expiresAt).toLocaleTimeString(getFormatLocale()) })}</button>)}
    <div className="modal-actions"><button type="button" disabled={busy} onClick={() => setChoosing(false)}>{t('閉じる')}</button></div>
  </section></div>, document.body)}</>
  return <>{lossNoticePortal}<button className="topbar-button" type="button" disabled={busy} onClick={() => setChoosing(true)}>{t('保存候補を確認（{count}件）', { count: inbox.length })}</button></>
}
