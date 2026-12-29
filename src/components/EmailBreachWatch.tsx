import { ChevronRight, LoaderCircle } from 'lucide-react'
import { useMemo, useRef, useState } from 'react'
import {
  EMAIL_BREACH_CONSENT, checkEmailBreaches, collectEmailAccounts, emailBreachStopMessage, maskApiKey,
  type EmailBreachReport, type EmailBreachWatch as Watch, type HibpTransport,
} from '../features/security/emailBreaches'
import type { SpaceKind, VaultEntry } from '../features/vault/types'
import { getFormatLocale, t } from '../i18n'

/**
 * The e-mail breach watch section of the security window. Off by default; turning it on first shows that
 * the address itself goes to Have I Been Pwned. It asks only when the person presses the button.
 * Without a transport (the browser version, where HIBP refuses keyed requests from a page) it says so.
 */
export function EmailBreachWatch({ entries, watch, transport, onWatchChange, onOpenEntry }: {
  entries: VaultEntry[]
  watch: Watch
  /** How the request reaches HIBP; missing in the browser version. */
  transport?: HibpTransport
  /** Saves the new setting in the encrypted personal settings. */
  onWatchChange: (next: Watch) => void | Promise<void>
  onOpenEntry: (space: SpaceKind, id: string) => void
}) {
  const accounts = useMemo(() => collectEmailAccounts(entries), [entries])
  const excluded = useMemo(() => new Set(watch.excluded), [watch.excluded])
  const targets = accounts.filter(account => !excluded.has(account.address))
  const [confirming, setConfirming] = useState(false)
  const [keyDraft, setKeyDraft] = useState('')
  const [report, setReport] = useState<EmailBreachReport | null>(null)
  const [progress, setProgress] = useState<{ done: number; total: number } | null>(null)
  const running = useRef(false)
  const canCheck = Boolean(transport) && Boolean(watch.apiKey) && targets.length > 0 && !progress

  function toggle(next: boolean) {
    if (next) { setConfirming(true); return }
    setConfirming(false); setReport(null)
    void onWatchChange({ ...watch, enabled: false })
  }
  function setIncluded(address: string, included: boolean) {
    const rest = watch.excluded.filter(item => item !== address)
    void onWatchChange({ ...watch, excluded: included ? rest : [...rest, address] })
  }
  async function run() {
    if (running.current || !transport || !canCheck) return
    running.current = true
    const addresses = targets.map(account => account.address)
    setReport(null); setProgress({ done: 0, total: addresses.length })
    try {
      setReport(await checkEmailBreaches(addresses, watch.apiKey, { transport, onProgress: (done, total) => setProgress({ done, total }) }))
    } finally {
      running.current = false
      setProgress(null)
    }
  }

  const breached = report?.results.filter(result => result.state === 'breached') ?? []
  const clean = report ? report.results.length - breached.length : 0
  const usesOf = (address: string) => accounts.find(account => account.address === address)?.entries ?? []

  return <section className="email-breach-watch" aria-labelledby="email-breach-title" aria-live="polite">
    <h3 id="email-breach-title">{t('メールアドレスの漏えい')}{watch.enabled ? t('（入）') : t('（切）')}</h3>
    <label><input type="checkbox" checked={watch.enabled} aria-label={t('メールアドレスの漏えいを調べる')} aria-describedby="email-breach-consent"
      onChange={event => toggle(event.target.checked)} /><span><strong>{t('金庫のメールアドレスが漏えいに載っていないかを、Have I Been Pwned で調べる')}</strong>
      <small id="email-breach-consent">{t(EMAIL_BREACH_CONSENT)} {t('使うには、Have I Been Pwned で買った自分の API キーが要ります。キーは暗号化した個人の金庫に保存します。')}</small></span></label>
    {confirming && !watch.enabled && <div className="breach-result warning" role="alertdialog" aria-labelledby="email-breach-confirm">
      <strong id="email-breach-confirm">{t('メールアドレスそのものを Have I Been Pwned へ送ります。よろしいですか？')}</strong>
      <small>{t(EMAIL_BREACH_CONSENT)}</small>
      <div className="modal-actions">
        <button type="button" className="secondary" onClick={() => setConfirming(false)}>{t('やめる')}</button>
        <button type="button" className="primary" onClick={() => { setConfirming(false); void onWatchChange({ ...watch, enabled: true }) }}>{t('送ることに同意して入にする')}</button>
      </div>
    </div>}
    {watch.enabled && <>
      {!transport && <p className="breach-error" role="status">{t('Have I Been Pwned はキーの要る問い合わせをブラウザの画面から受け付けません。デスクトップ版で調べてください。')}</p>}
      <div className="email-breach-key">
        <span>{t('API キー：')}{watch.apiKey ? maskApiKey(watch.apiKey) : t('未設定')}</span>
        <input type="password" autoComplete="off" spellCheck={false} aria-label={t('Have I Been Pwned の API キー')} placeholder={t('キーを貼る')}
          value={keyDraft} onChange={event => setKeyDraft(event.target.value)} />
        <button type="button" className="secondary" disabled={!keyDraft.trim()}
          onClick={() => { void onWatchChange({ ...watch, apiKey: keyDraft.trim() }); setKeyDraft('') }}>{t('キーを保存')}</button>
        {watch.apiKey && <button type="button" className="secondary" onClick={() => void onWatchChange({ ...watch, apiKey: String() })}>{t('キーを消す')}</button>}
      </div>
      {accounts.length ? <fieldset className="email-breach-accounts"><legend>{t('調べる宛先（外す物は印を外す）')}</legend>
        {accounts.map(account => <label key={account.address}><input type="checkbox" checked={!excluded.has(account.address)}
          onChange={event => setIncluded(account.address, event.target.checked)} /><span>{account.address}<small>{t('{count}件の項目で使用', { count: account.entries.length })}</small></span></label>)}
      </fieldset> : <p>{t('金庫のユーザー名・メールの欄に、メールアドレスの形の物がありません。')}</p>}
      <p>{t('{count}件を調べます。1 件ずつ問い合わせ、回数の上限に当たったら指示された秒数だけ待ちます。', { count: targets.length })}</p>
      {report && <div className={breached.length ? 'breach-result danger' : 'breach-result clear'} role="status">
        <strong>{breached.length ? t('漏えいに載っていた宛先が{count}件あります', { count: breached.length }) : t('調べた宛先は、どの漏えいにも載っていませんでした')}</strong>
        <small>{t('{count}件を調べました・{when}', { count: report.results.length, when: new Date(report.checkedAt).toLocaleString(getFormatLocale()) })}{clean ? t('・{count}件は見つかりませんでした（見つからなくても、漏れていないとは言い切れません）', { count: clean }) : ''}</small>
      </div>}
      {report?.stopped && <p className="breach-error" role="alert">{emailBreachStopMessage(report.stopped)}{report.unchecked.length ? t('（{count}件はまだ調べていません）', { count: report.unchecked.length }) : ''}</p>}
      {breached.length > 0 && <ul className="email-breach-results">{breached.map(result => <li key={result.address}>
        <strong>{result.address}</strong>
        <ul>{result.state === 'breached' && result.breaches.map(breach => <li key={breach.name}>
          {t('{title}（{date}）', { title: breach.title, date: breach.breachDate || t('日付不明') })}{breach.dataClasses.length ? t('：{classes}', { classes: breach.dataClasses.join(t('・')) }) : ''}</li>)}</ul>
        <ul>{usesOf(result.address).map(use => <li key={`${use.space}/${use.id}`}><button type="button" className="security-audit-open" onClick={() => onOpenEntry(use.space, use.id)}>
          <span><strong>{use.path}</strong><small>{t('この宛先を使う項目 — パスワードを変えてください')}</small></span><ChevronRight size={18} aria-hidden="true" /></button></li>)}</ul>
      </li>)}</ul>}
      <button type="button" className="secondary" disabled={!canCheck} onClick={() => void run()}>
        {progress ? <><LoaderCircle size={16} aria-hidden="true" />{t('{done}/{total}件目を調べています…', { done: progress.done, total: progress.total })}</> : t('漏えいを調べる')}
      </button>
    </>}
  </section>
}
