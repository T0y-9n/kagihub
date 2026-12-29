import { failureText } from '../i18n/failureText'
import { confirmAction } from '../core/confirmAction'
import { useEffect, useRef, useState } from 'react'
import type { VaultEntry } from '../features/vault/types'
import { entryField } from '../features/vault/types'
import { beginSiteRotation, changePasswordUrl, finishSiteRotation, markChangePageOpened, pendingSiteRotation, rotationSiteOrigin } from '../features/vault/siteRotation'
import { canReachBrowserExtension, deliverSiteRotation, prepareSiteRotation } from '../integrations/browserExtension'
import { openSitePage } from '../integrations/sitePage'
import { copySecret, currentClipboardClearSeconds } from '../features/security/clipboardGuard'
import { clipboardClearPhrase } from '../features/security/clipboardClearDelay'
import { t } from '../i18n'

interface Props {
  entry: VaultEntry
  current: () => VaultEntry | undefined
  save: (expected: VaultEntry, next: VaultEntry) => Promise<void>
}

// Once a password is past its update date, take the person to the site, ready to change it.
// The app keeps the new value pending and opens the site's change page; the person submits on the site and
// confirms here. Where the browser extension can be reached it also fills the site's form (never submits).
export function SiteRotationPanel({ entry, current, save }: Props) {
  const [busy, setBusy] = useState(false)
  const [notice, setNotice] = useState('')
  const [review, setReview] = useState<{ ticket: string; mode: 'change' | 'login'; id: string } | null>(null)
  const active = useRef(true)
  const running = useRef(false)
  useEffect(() => { active.current = true; return () => { active.current = false } }, [])
  const pending = entry.siteRotation
  const origin = rotationSiteOrigin(entry.url)
  if (entry.kind !== 'login' || (!origin && !pending)) return null
  const extension = canReachBrowserExtension()
  const run = async (action: () => Promise<void>) => {
    if (running.current) return
    running.current = true; setBusy(true); setNotice('')
    try { await action() } catch (error) {
      if (active.current) setNotice(failureText(error, t('操作に失敗しました。')))
    } finally { running.current = false; if (active.current) setBusy(false) }
  }
  const live = () => {
    const latest = current()
    if (!active.current || latest !== entry) throw new Error(t('金庫または項目が変更されました。選び直してください。'))
    return latest
  }
  const pageFor = (site: string, purpose: 'username' | 'password') => purpose === 'password' ? changePasswordUrl(site) : site + '/'

  // Shared items carry no pending value (the shared document keeps none), so only the page is opened.
  if (entry.space !== 'personal') {
    if (!origin || !entryField(entry, 'password')) return null
    return <section className="detail-section" aria-label={t('サイトのパスワードを変更')}><h3>{t('サイトのパスワードを変更')}</h3>
      <p>{t('サイトのパスワード変更のページを開きます。共有の項目は、サイトで変えた後に「編集」で新しいパスワードを入れてください。')}</p>
      <p>{origin}</p>
      <div className="section-actions"><button type="button" className="secondary" disabled={busy}
        onClick={() => void run(() => openSitePage(changePasswordUrl(origin)))}>{t('変更のページを開く')}</button></div>
      {notice && <p role="status">{notice}</p>}
    </section>
  }

  // Opens the change page for the pending change and records that it was opened, which lets the person
  // confirm the new value themselves where the extension cannot check the login.
  const openPage = async (id: string) => {
    const target = current()
    if (!active.current || !target) throw new Error(t('金庫または項目が変更されました。選び直してください。'))
    const proposal = pendingSiteRotation(target, id)
    await openSitePage(pageFor(proposal.origin, proposal.purpose))
    const opened = markChangePageOpened(target, id)
    if (opened !== target) await save(target, opened)
  }
  const start = async (purpose: 'username' | 'password') => {
    const expected = live(), next = beginSiteRotation(expected, purpose)
    await save(expected, next)
    if (purpose === 'password') await openPage(next.siteRotation!.id)
  }
  const copy = async (value: 'previous' | 'next') => {
    const proposal = pendingSiteRotation(live(), pending!.id)
    await copySecret(proposal[value])
    if (active.current) setNotice(t('写しました。サイトの欄に貼ってください。写しは{clipboardClearPhrase}。', { clipboardClearPhrase: clipboardClearPhrase(currentClipboardClearSeconds()) }))
  }
  const prepare = async (mode: 'change' | 'login') => {
    setReview(null)
    const target = live(), proposal = pendingSiteRotation(target, pending!.id)
    const ticket = await prepareSiteRotation(target.id, proposal, mode)
    live()
    setReview({ ticket, mode, id: proposal.id })
  }
  const deliver = async () => {
    if (!review) return
    setReview(null)
    const expected = live(), proposal = pendingSiteRotation(expected, review.id)
    await deliverSiteRotation(expected.id, proposal, review.mode, review.ticket)
    live()
    if (review.mode === 'login' && !proposal.loginFilled) {
      await save(expected, { ...expected, siteRotation: { ...proposal, loginFilled: true } })
    }
    setNotice(t('サイトに入力しました。サイトで送信し、結果を確認してください。'))
  }
  const finish = async (outcome: 'confirmed-new' | 'confirmed-old') => {
    const expected = live(), proposal = pending!
    const question = outcome === 'confirmed-new' ? t('新しい値でログインできましたか？ 確認した値を金庫に採用します。') :
      t('元の値でログインできましたか？ 保留している新しい値を破棄します。')
    if (!await confirmAction(question)) return
    await save(expected, finishSiteRotation(live(), proposal.id, outcome, { personConfirmed: !proposal.loginFilled }))
    setReview(null)
  }
  const label = pending?.purpose === 'username' ? 'ID' : t('パスワード')
  const canAdopt = pending && (pending.loginFilled || (!extension && pending.pageOpened))
  return <section className="detail-section" aria-label={t('サイトのログイン情報を変更')}><h3>{t('サイトのログイン情報を変更')}</h3>
    <p>{pending ? t('変更を保留中です。サイトで送信し、ログインできた値を確認してください。')
      : t('新しい値を作って金庫に保留し、サイトの変更のページを開きます。送信はサイトでご自身で押してください。')}</p>
    <p>{origin || pending?.origin}</p>
    {!pending ? <div className="section-actions">
      <button type="button" className="secondary" disabled={busy} onClick={() => void run(() => start('password'))}>{t('パスワードを変更')}</button>
      {extension && <button type="button" className="secondary" disabled={busy} onClick={() => void run(() => start('username'))}>{t('IDを変更')}</button>}
    </div> : <>
      <p>{t('サイトで現在の{label}を求められたら、「今の{label}をコピー」で写して貼ってください。', { label })}</p>
      <div className="section-actions">
        {origin && <button type="button" className="secondary" disabled={busy} onClick={() => void run(() => openPage(pending.id))}>{t('変更のページを開く')}</button>}
        <button type="button" className="secondary" disabled={busy} onClick={() => void run(() => copy('previous'))}>{t('今の{label}をコピー', { label })}</button>
        <button type="button" className="secondary" disabled={busy} onClick={() => void run(() => copy('next'))}>{t('新しい{label}をコピー', { label })}</button>
      </div>
      {origin && extension && <><p>{t('拡張にサイトの権限を許可し、対象アカウントの画面をタブ1枚で開くと、拡張がフォームに入力します（送信はしません）。')}</p>
        <div className="section-actions">
          <button className="secondary" type="button" disabled={busy} onClick={() => void run(() => prepare('change'))}>{t('変更用のタブを確認')}</button>
          <button className="secondary" type="button" disabled={busy} onClick={() => void run(() => prepare('login'))}>{t('ログイン用のタブを確認')}</button>
        </div>
        {review?.id === pending.id && <button type="button" disabled={busy} onClick={() => void run(deliver)}>
          {review.mode === 'change' ? t('変更フォームに新しい{label}を一度入力', { label }) : t('ログインフォームに新しい{label}を一度入力', { label })}</button>}
      </>}
      {canAdopt && <button type="button" disabled={busy} onClick={() => void run(() => finish('confirmed-new'))}>{t('新しい値でログインできたので採用')}</button>}
      <button className="secondary" type="button" disabled={busy} onClick={() => void run(() => finish('confirmed-old'))}>{t('元の値でログインできたので保留を破棄')}</button>
    </>}
    {notice && <p role="status">{notice}</p>}
  </section>
}
