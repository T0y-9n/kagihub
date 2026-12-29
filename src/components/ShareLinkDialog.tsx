import { useCopied } from './useCopied'
import { failureText } from '../i18n/failureText'
import { confirmAction } from '../core/confirmAction'
import { Copy, Link2, RefreshCw, X } from 'lucide-react'
import { useEffect, useMemo, useRef, useState } from 'react'
import { copySecret } from '../features/security/clipboardGuard'
import {
  canShareByLink, createShareLink, DEFAULT_SHARE_EXPIRY_SECONDS, DEFAULT_SHARE_FIELDS, DEFAULT_SHARE_VIEWS, loadShareLinks,
  normalizeRelayUrl, revokeShareLink, saveShareLinks, SHARE_EXPIRY_CHOICES, SHARE_VIEW_CHOICES, shareableFields, shareFieldLabel,
  shareLinkStatus, type ShareFieldKind, type ShareLinkRecord,
} from '../features/sharing/shareLink'
import type { VaultEntry } from '../features/vault/types'
import { getFormatLocale, t } from '../i18n'

type Status = { remaining: number } | 'checking' | 'error' | 'gone'

/**
 * Hands chosen fields of one item to someone through a link that expires and opens a set number of
 * times. The links this device made for the item are listed below, with their state and a revoke button.
 */
export function ShareLinkDialog({ entry, relayUrl, onOpenRelaySettings, onClose }: {
  entry: VaultEntry
  relayUrl: string
  onOpenRelaySettings: () => void
  onClose: () => void
}) {
  const available = useMemo(() => shareableFields(entry), [entry])
  const allowed = canShareByLink(entry)
  const [fields, setFields] = useState<ShareFieldKind[]>(() => available.map(field => field.kind).filter(kind => DEFAULT_SHARE_FIELDS.includes(kind)))
  const [expiry, setExpiry] = useState(DEFAULT_SHARE_EXPIRY_SECONDS)
  const [views, setViews] = useState<number>(DEFAULT_SHARE_VIEWS)
  const [passphrase, setPassphrase] = useState('')
  const [link, setLink] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const { copied, failed, copy: runCopy } = useCopied()
  const [records, setRecords] = useState<ShareLinkRecord[]>(() => loadShareLinks())
  const [statuses, setStatuses] = useState<Record<string, Status>>({})
  const active = useRef(true)
  const onCloseRef = useRef(onClose)
  onCloseRef.current = onClose
  const held = useRef({ busy, link })
  held.current = { busy, link }
  const asking = useRef(false)
  // The link is shown only once, so leaving it takes a yes; while it is being made there is nothing to leave yet.
  const close = async () => {
    if (held.current.busy || asking.current) return
    if (held.current.link) {
      asking.current = true
      const noted = await confirmAction(t('閉じると、この内容は二度と表示できません。控えましたか？'))
      asking.current = false
      if (!noted || !active.current) return
    }
    onCloseRef.current()
  }
  const mine = records.filter(record => record.entryId === entry.id && record.space === entry.space)

  useEffect(() => {
    active.current = true
    const onKey = (event: KeyboardEvent) => { if (event.key === 'Escape') void close() }
    window.addEventListener('keydown', onKey)
    // Asks the relay once on opening; later only when the person presses refresh.
    void refresh()
    // The link (and its key) leaves memory with the window.
    return () => { active.current = false; window.removeEventListener('keydown', onKey) }
  }, [])

  const refresh = async () => {
    const current = loadShareLinks().filter(record => record.entryId === entry.id && record.space === entry.space)
    setStatuses(previous => ({ ...previous, ...Object.fromEntries(current.map(record => [record.id, 'checking' as const])) }))
    const gone = new Set<string>()
    const next: Record<string, Status> = {}
    await Promise.all(current.map(async record => {
      try {
        const status = await shareLinkStatus(record)
        if (status) next[record.id] = { remaining: status.remaining }
        // A relay can answer 404 by mistake, and this record holds the only key that revokes the link.
        else if (Date.parse(record.expiresAt) > Date.now()) next[record.id] = 'gone'
        else gone.add(record.id)
      } catch {
        next[record.id] = 'error'
      }
    }))
    if (!active.current) return
    const kept = loadShareLinks().filter(record => !gone.has(record.id))
    saveShareLinks(kept)
    setRecords(kept)
    setStatuses(previous => ({ ...previous, ...next }))
  }

  const create = async () => {
    setError('')
    setBusy(true)
    try {
      const made = await createShareLink({ relayUrl, entry, fields, expiresInSeconds: expiry, maxViews: views, passphrase: passphrase || undefined })
      if (!active.current) return
      const kept = [...loadShareLinks(), made.record]
      saveShareLinks(kept)
      setRecords(kept)
      setStatuses(previous => ({ ...previous, [made.record.id]: { remaining: made.record.maxViews } }))
      setLink(made.link)
      setPassphrase('')
    } catch (caught) {
      if (active.current) setError(failureText(caught, t('リンクを作れませんでした')))
    } finally {
      if (active.current) setBusy(false)
    }
  }

  const revoke = async (record: ShareLinkRecord) => {
    setError('')
    try {
      await revokeShareLink(record)
      const kept = loadShareLinks().filter(item => item.id !== record.id)
      saveShareLinks(kept)
      if (active.current) setRecords(kept)
    } catch (caught) {
      if (active.current) setError(failureText(caught, t('取り消せませんでした')))
    }
  }

  const copy = async () => {
    // The link carries the key: it is a secret, so it leaves the clipboard like a password does.
    await runCopy(() => copySecret(link))
  }

  const toggle = (kind: ShareFieldKind, on: boolean) => setFields(previous => on ? [...previous, kind] : previous.filter(item => item !== kind))
  const ready = Boolean(relayUrl) && allowed.allowed && fields.length > 0 && !busy

  return <div className="modal-backdrop" onClick={(event) => { if (event.target === event.currentTarget && !link) void close() }}>
    <section className="modal share-link-dialog" role="dialog" aria-modal="true" aria-label={t('リンクで渡す')}>
      <div className="modal-header">
        <div><span className="eyebrow">{t('リンクで渡す')}</span><h2>{entry.title}</h2></div>
        <button type="button" className="icon-button" disabled={busy} onClick={() => void close()} aria-label={t('閉じる')} autoFocus><X /></button>
      </div>
      <p className="dialog-lead">{t('選んだ欄をこの端末で暗号化し、置き場には暗号文・期限・残りの回数だけを預けます。鍵はリンクの # の後ろにだけ載り、置き場には届きません。')}</p>
      <details className="field-hint">
        <summary>{t('詳しく')}</summary>
        <p>{t('共有された内容は受け手のブラウザー内で復号します。置き場は受け取り画面のプログラムを配信するため、運営者を信頼できる置き場を選んでください。')}</p>
      </details>
      {!relayUrl && <div className="share-relay-missing">
        <p role="status">{t('共有リンクの置き場が未設定です。')}</p>
        <button type="button" className="secondary" onClick={onOpenRelaySettings}>{t('置き場を設定する')}</button>
      </div>}
      {!allowed.allowed && <p className="form-error" role="alert">{t(allowed.reason)}</p>}
      {available.length === 0 && <p className="form-error" role="alert">{t('この種類の項目には、リンクで渡せる欄がまだありません。')}</p>}
      {!link && available.length > 0 && <form className="share-link-form" onSubmit={(event) => { event.preventDefault(); if (ready) void create() }}>
        <fieldset>
          <legend>{t('渡す欄')}</legend>
          {available.map(field => <label key={field.kind} className="checkbox-row">
            <input type="checkbox" name={`share-field-${field.kind}`} checked={fields.includes(field.kind)} onChange={(event) => toggle(field.kind, event.target.checked)} />
            {shareFieldLabel(field.kind)}
          </label>)}
        </fieldset>
        <div className="form-grid share-link-options">
          <label>{t('期限')}
            <select name="share-expiry" value={expiry} onChange={(event) => setExpiry(Number(event.target.value))}>
              {SHARE_EXPIRY_CHOICES.map(choice => <option key={choice.seconds} value={choice.seconds}>{t(choice.label)}</option>)}
            </select>
          </label>
          <label>{t('開ける回数')}
            <select name="share-views" value={views} onChange={(event) => setViews(Number(event.target.value))}>
              {SHARE_VIEW_CHOICES.map(count => <option key={count} value={count}>{t('{count} 回', { count })}</option>)}
            </select>
          </label>
          <label>{t('合言葉（任意）')}
            <input type="password" name="share-passphrase" autoComplete="new-password" value={passphrase} onChange={(event) => setPassphrase(event.target.value)} />
          </label>
        </div>
        <p className="field-hint">{t('合言葉を付けたら、リンクとは別の方法（電話・別のアプリ）で伝えてください。')}</p>
        <div className="modal-actions"><button type="submit" className="primary" disabled={!ready}><Link2 size={16} />{busy ? t('作っています…') : t('リンクを作る')}</button></div>
      </form>}
      {link && <div className="share-link-made">
        <label>{t('リンク（この窓を閉じると二度と出ません）')}
          <input name="share-link" readOnly value={link} onFocus={(event) => event.currentTarget.select()} />
        </label>
        <button type="button" className="secondary" onClick={() => void copy()}><Copy size={16} />{copied ? t('コピーしました') : t('リンクをコピー')}</button>
        {failed && <small className="form-error" role="alert">{t('コピーできませんでした。')}</small>}
      </div>}
      {error && <p className="form-error" role="alert">{error}</p>}
      <section className="share-link-list" aria-labelledby="share-link-list-title">
        <div className="share-link-list-head">
          <h3 id="share-link-list-title">{t('この項目の共有リンク（この端末で作った物）')}</h3>
          <button type="button" className="secondary" onClick={() => void refresh()} aria-label={t('状況を更新')}><RefreshCw size={15} />{t('更新')}</button>
        </div>
        {mine.length === 0 ? <p className="field-hint">{t('まだありません。')}</p> : <ul>
          {mine.map(record => {
            const status = statuses[record.id]
            return <li key={record.id} className="share-link-row">
              <span>{record.fields.map(shareFieldLabel).join(t('・'))}{record.passphrase ? t('（合言葉あり）') : ''}</span>
              <span>{t('期限 {count}', { count: new Date(record.expiresAt).toLocaleString(getFormatLocale()) })}</span>
              <span>{status === 'checking' || status === undefined ? t('確かめています') : status === 'error' ? t('置き場に届きません') : status === 'gone' ? t('置き場にありません（使い切ったか取り消し済み）') : t('残り {remaining} 回', { remaining: status.remaining })}</span>
              <button type="button" className="danger-quiet" onClick={() => void revoke(record)}>{t('取り消す')}</button>
            </li>
          })}
        </ul>}
      </section>
    </section>
  </div>
}

/** The relay address setting shown in the security settings. Empty means share links are off. */
export function ShareRelaySetting({ value, onSave }: { value: string; onSave: (next: string) => void }) {
  const [draft, setDraft] = useState(value)
  const [error, setError] = useState('')
  const [saved, setSaved] = useState(false)
  const save = () => {
    try {
      const normalized = normalizeRelayUrl(draft)
      onSave(normalized)
      setDraft(normalized)
      setError('')
      setSaved(true)
    } catch (caught) {
      setSaved(false)
      setError(failureText(caught, t('URL が読めません')))
    }
  }
  return <section className="share-relay-setting" aria-labelledby="share-relay-title">
    <h3 id="share-relay-title">{t('共有リンクの置き場')}</h3>
    <p>{t('「リンクで渡す」で作るリンクの預け先です。置き場には暗号文・期限・残りの回数だけが届きます。空のままなら、リンクは作れません。')}</p>
    <div className="form-grid"><label className="span-2">{t('置き場の URL')}
      <input type="url" name="share-relay-url" inputMode="url" placeholder="https://" value={draft} onChange={(event) => { setDraft(event.target.value); setSaved(false); setError('') }} />
    </label></div>
    <button type="button" className="secondary" onClick={save}>{t('置き場を保存')}</button>
    {saved && <p className="breach-result clear" role="status">{draft ? t('保存しました') : t('置き場を外しました')}</p>}
    {error && <p className="form-error" role="alert">{error}</p>}
  </section>
}
