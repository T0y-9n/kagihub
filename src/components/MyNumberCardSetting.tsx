import { failureText } from '../i18n/failureText'
import { confirmAction } from '../core/confirmAction'
import { FileKey2, IdCard } from 'lucide-react'
import { useEffect, useRef, useState } from 'react'
import { loadRememberedKeyFile, type RememberedKeyFile } from '../features/keyfile/rememberedKeyFile'
import { myNumberCardReader } from '../features/security/myNumberCardReaders'
import {
  myNumberCardDeviceAvailable,
  myNumberCardDeviceUnavailableMessage,
  myNumberCardSummaries,
  readMyNumberCardRecord,
  registerMyNumberCardForVault,
  removeMyNumberCard,
  type MyNumberCardSummary,
} from '../features/security/myNumberCardUnlock'
import type { LocalVaultUnlockTarget } from '../storage/vaultPersistence'
import { getFormatLocale, t, useLocale } from '../i18n'
import { MyNumberCardErrorMessage } from './MyNumberCardReaderHelp'
import { PhoneCardQr, phoneCardQrImage } from './PhoneCardQr'
import { phoneCardReader } from '../features/security/phoneCardReader'

function readSummaries(target: LocalVaultUnlockTarget): MyNumberCardSummary[] {
  try {
    const record = readMyNumberCardRecord(target.vaultId)
    return record?.userId === target.userId ? myNumberCardSummaries(record) : []
  } catch { return [] }
}

/**
 * Security settings section for My Number card unlock on this device. Registering checks the main passphrase and key
 * file once, then has the card (on an IC card reader) sign with its user-authentication PIN. The card's number and
 * personal data are never read.
 */
export function MyNumberCardSetting({ target, relayUrl = '' }: { target: LocalVaultUnlockTarget; relayUrl?: string }) {
  const locale = useLocale()
  const [cards, setCards] = useState<MyNumberCardSummary[]>(() => readSummaries(target))
  const [label, setLabel] = useState(t('マイナンバーカード'))
  const [rememberedKeyFile, setRememberedKeyFile] = useState<RememberedKeyFile | null>(null)
  const [keyFile, setKeyFile] = useState<File | null>(null)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const [notice, setNotice] = useState('')
  // The last card error as thrown, so a missing reader can show where to get one and its driver.
  const [readerError, setReaderError] = useState<unknown>(null)
  const [protectionReady, setProtectionReady] = useState<boolean | null>(null)
  const passphrase = useRef<HTMLInputElement>(null)
  const pin = useRef<HTMLInputElement>(null)
  const reader = myNumberCardReader()
  const [phoneQr, setPhoneQr] = useState<{ image: string; stop: AbortController } | null>(null)

  useEffect(() => { setCards(readSummaries(target)) }, [target.vaultId, target.userId])
  useEffect(() => {
    let active = true
    void myNumberCardDeviceAvailable().then(ready => { if (active) setProtectionReady(ready) })
    return () => { active = false }
  }, [])
  useEffect(() => {
    let mounted = true
    void loadRememberedKeyFile().then(value => { if (mounted) setRememberedKeyFile(value) }).catch(() => undefined)
    return () => { mounted = false }
  }, [])

  // onPhone: the card is read by an iPhone (its PIN is typed there); otherwise by the reader on this PC.
  const register = async (onPhone = false) => {
    if (!protectionReady || busy || (!onPhone && !reader) || (onPhone && !relayUrl)) return
    setError(''); setNotice(''); setReaderError(null)
    const value = passphrase.current?.value ?? ''
    const pinValue = onPhone ? '' : pin.current?.value ?? ''
    if (!value) { setError(t('金庫パスフレーズを入力してください。')); return }
    if (!onPhone && !/^\s*[0-9０-９]{4}\s*$/u.test(pinValue)) { setError(t('カードの利用者証明用の暗証番号（数字 4 桁）を入れてください。')); return }
    let chosen: unknown = rememberedKeyFile?.value ?? null
    if (keyFile) {
      try { chosen = JSON.parse(await keyFile.text()) as unknown } catch { setError(t('key ファイルを読み込めませんでした。')); return }
    }
    if (!chosen) { setError(t('解錠に使う key ファイルを選んでください。')); return }
    if (passphrase.current) passphrase.current.value = ''
    if (pin.current) pin.current.value = ''
    setBusy(true)
    const stop = new AbortController()
    const using = onPhone
      ? phoneCardReader({ relayUrl, signal: stop.signal, onQr: text => setPhoneQr({ image: phoneCardQrImage(text), stop }) })
      : reader!
    try {
      setCards(await registerMyNumberCardForVault(value, chosen, target, label, pinValue, using))
      setNotice(t('マイナンバーカードを登録しました。次からはロック画面でカードを読み取り機に置き、暗証番号を入れて開けます。'))
    } catch (caught) {
      if (!stop.signal.aborted) {
        setReaderError(caught)
        setError(failureText(caught, t('マイナンバーカードを登録できませんでした。')))
      }
    } finally { setPhoneQr(null); setBusy(false) }
  }

  const remove = async (card: MyNumberCardSummary) => {
    if (!await confirmAction(t('「{label}」を外します。この端末では、そのカードで開けなくなります。よろしいですか？', { label: card.label }))) return
    try { removeMyNumberCard(target.vaultId, card.cardId); setCards(readSummaries(target)); setNotice(t('マイナンバーカードを外しました。')) }
    catch { setError(t('マイナンバーカードを外せませんでした。')) }
  }

  // The card exists only in Japan, so only the Japanese screen offers it. A card already registered can
  // still be removed in every language: a lost card must not stay registered.
  const offered = locale === 'ja'
  if (!offered && cards.length === 0) return null
  return <section className="my-number-card-setting emergency-access-setting" aria-labelledby="my-number-card-title">
    <h3 id="my-number-card-title"><IdCard size={16} aria-hidden="true" /> {cards.length > 0 ? t('マイナンバーカード（{count} 枚）', { count: cards.length }) : t('マイナンバーカード（なし）')}</h3>
    {offered && protectionReady && <p>{t('IC カードの読み取り機にマイナンバーカードを置き、利用者証明用の暗証番号（数字 4 桁）を入れるだけで、この端末の金庫が開きます（パスフレーズと key ファイルは要りません）。カードの番号や氏名などは読みません。使う PC ごとに 1 回ずつ登録します。')}</p>}
    {cards.length > 0 && <ul className="security-key-list">{cards.map(card => <li key={card.cardId}>
      <span><strong>{card.label}</strong>
        <small>{t('登録：{date}', { date: new Date(card.createdAt).toLocaleString(getFormatLocale()) })} · {card.lastUsedAt ? t('最後に使用：{date}', { date: new Date(card.lastUsedAt).toLocaleString(getFormatLocale()) }) : t('まだ使われていません')}</small></span>
      <button type="button" className="secondary" disabled={busy} onClick={() => remove(card)}>{t('外す')}</button>
    </li>)}</ul>}
    {offered && protectionReady === false && reader && <p className="breach-result warning" role="status">{myNumberCardDeviceUnavailableMessage()}</p>}
    {offered && (protectionReady || (protectionReady === false && !reader)) && (!reader && (!protectionReady || !relayUrl)
      ? <p className="breach-result settings-availability" role="status">{t('この画面ではマイナンバーカードを読めません。デスクトップアプリか、鍵ハブ拡張を入れた Chrome・Edge で開いてください（同じ PC にデスクトップアプリも要ります）。')}</p>
      : <div className="form-grid security-key-register">
        <label>{t('カードの名前')}<input value={label} maxLength={60} onChange={(event) => setLabel(event.target.value)} /></label>
        <label>{t('金庫パスフレーズ')}<input ref={passphrase} type="password" autoComplete="current-password" /></label>
        {rememberedKeyFile && !keyFile
          ? <p><small>{t('記憶済みの key ファイルで確かめます。')}</small></p>
          : <label className={`keyfile-drop settings-file-picker${keyFile ? ' has-file' : ''}`}>
            <FileKey2 size={20} aria-hidden="true" />
            <span title={keyFile?.name}>{keyFile?.name ?? t('key ファイルを選ぶ')}</span>
            <small>{t('.kvkey ファイル')}</small>
            <input type="file" aria-label={t('key ファイルを選ぶ')} accept=".kvkey,application/json"
              onChange={event => setKeyFile(event.target.files?.[0] ?? null)} />
          </label>}
        {reader && <>
          <label>{t('マイナンバーカードの暗証番号（数字 4 桁）')}<input ref={pin} type="password" inputMode="numeric" maxLength={4} autoComplete="off" /></label>
          <p><small>{t('利用者証明用の暗証番号です。3 回まちがえるとカードが止まり、役所での解除が要ります。')}</small></p>
          <button type="button" className="secondary" disabled={busy || !label.trim()} onClick={() => void register()}>
            {busy && !phoneQr ? t('カードを読んでいます。読み取り機から離さないでください…') : t('マイナンバーカードを登録する')}</button>
        </>}
        {relayUrl && !phoneQr && <button type="button" className="secondary" disabled={busy || !label.trim()} onClick={() => void register(true)}>
          {t('iPhone でカードを読んで登録する')}</button>}
        {phoneQr && <PhoneCardQr image={phoneQr.image} onCancel={() => phoneQr.stop.abort()} />}
      </div>)}
    <MyNumberCardErrorMessage message={error} error={readerError} />
    {notice && <p className="breach-result clear" role="status">{notice}</p>}
  </section>
}
