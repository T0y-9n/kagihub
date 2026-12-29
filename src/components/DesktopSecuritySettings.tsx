import { invoke } from '@tauri-apps/api/core'
import { listen } from '@tauri-apps/api/event'
import { useEffect, useState } from 'react'
import { AUTO_TYPE_STATUS_EVENT, configureAutoTypeShortcut, configureGlobalShortcut, configureSummonShortcut, type GlobalShortcutStatus, QUICK_ACCESS_STATUS_EVENT, SUMMON_STATUS_EVENT } from '../desktop/quickAccess'
import { DEFAULT_QUICK_ACCESS_SETTINGS, normalizeGlobalShortcut, readQuickAccessSettings, saveQuickAccessSettings, type QuickAccessSettings } from '../features/security/quickAccessSettings'
import { windowsHelloEnableErrorMessage } from '../features/security/windowsHello'
import { t, tKey } from '../i18n'
import { nativeText } from '../i18n/nativeText'

const UNUSABLE_SHORTCUT = tKey('この近道キーは使えません。Ctrl・Alt・Shift などと文字を組み合わせてください。')

export interface WindowsHelloSettingsControl {
  enabled: boolean
  availability: 'checking' | 'available' | 'unavailable'
  unavailableReason?: string
  onEnable?: (passphrase: string, keyFile: unknown) => Promise<void>
  onDisable?: () => Promise<void>
}

export function DesktopSecuritySettings({ windowsHello }: { windowsHello?: WindowsHelloSettingsControl } = {}) {
  const [settings, setSettings] = useState<QuickAccessSettings>(() => {
    try { return readQuickAccessSettings() } catch { return { ...DEFAULT_QUICK_ACCESS_SETTINGS } }
  })
  const [shortcutDraft, setShortcutDraft] = useState(settings.shortcut)
  const [autoTypeShortcutDraft, setAutoTypeShortcutDraft] = useState(settings.autoTypeShortcut)
  const [status, setStatus] = useState<GlobalShortcutStatus | null>(null)
  const [autoTypeStatus, setAutoTypeStatus] = useState<GlobalShortcutStatus | null>(null)
  const [summonShortcutDraft, setSummonShortcutDraft] = useState(settings.summonShortcut)
  const [summonStatus, setSummonStatus] = useState<GlobalShortcutStatus | null>(null)
  const [helloFormOpen, setHelloFormOpen] = useState(false)
  const [helloPassphrase, setHelloPassphrase] = useState('')
  const [helloKeyFile, setHelloKeyFile] = useState<File | null>(null)
  const [helloBusy, setHelloBusy] = useState(false)
  const [helloError, setHelloError] = useState('')
  const [helloNotice, setHelloNotice] = useState('')

  useEffect(() => {
    let active = true
    const unlistens: (() => void)[] = []
    void invoke<GlobalShortcutStatus>('global_shortcut_status').then(value => { if (active) setStatus(value) }).catch(() => undefined)
    void listen<GlobalShortcutStatus>(QUICK_ACCESS_STATUS_EVENT, event => { if (active) setStatus(event.payload) })
      .then(stop => { if (active) unlistens.push(stop); else stop() })
    void invoke<GlobalShortcutStatus>('desktop_auto_type_shortcut_status').then(value => { if (active) setAutoTypeStatus(value) }).catch(() => undefined)
    void listen<GlobalShortcutStatus>(AUTO_TYPE_STATUS_EVENT, event => { if (active) setAutoTypeStatus(event.payload) })
      .then(stop => { if (active) unlistens.push(stop); else stop() })
    void invoke<GlobalShortcutStatus>('summon_shortcut_status').then(value => { if (active) setSummonStatus(value) }).catch(() => undefined)
    void listen<GlobalShortcutStatus>(SUMMON_STATUS_EVENT, event => { if (active) setSummonStatus(event.payload) })
      .then(stop => { if (active) unlistens.push(stop); else stop() })
    return () => { active = false; unlistens.forEach(stop => stop()) }
  }, [])

  const store = (next: QuickAccessSettings) => {
    try { saveQuickAccessSettings(next) }
    catch {
      setStatus({ enabled: settings.enabled, registered: false, shortcut: settings.shortcut, error: t('この端末に設定を保存できませんでした。') })
      return
    }
    setSettings(next)
    if (next.enabled !== settings.enabled || next.shortcut !== settings.shortcut) {
      void configureGlobalShortcut(next.enabled, next.shortcut).then(setStatus).catch(() => setStatus({
        enabled: next.enabled, registered: false, shortcut: next.shortcut, error: t('全体の近道キーを Windows に登録できませんでした。'),
      }))
    }
    if (next.autoTypeEnabled !== settings.autoTypeEnabled || next.autoTypeShortcut !== settings.autoTypeShortcut) {
      void configureAutoTypeShortcut(next.autoTypeEnabled, next.autoTypeShortcut).then(setAutoTypeStatus).catch(() => setAutoTypeStatus({
        enabled: next.autoTypeEnabled, registered: false, shortcut: next.autoTypeShortcut, error: t('Auto-Type の近道キーを Windows に登録できませんでした。'),
      }))
    }
    if (next.summonEnabled !== settings.summonEnabled || next.summonShortcut !== settings.summonShortcut) {
      void configureSummonShortcut(next.summonEnabled, next.summonShortcut).then(setSummonStatus).catch(() => setSummonStatus({
        enabled: next.summonEnabled, registered: false, shortcut: next.summonShortcut, error: t('全体の近道キーを Windows に登録できませんでした。'),
      }))
    }
  }
  const commitSummonShortcut = () => {
    const shortcut = normalizeGlobalShortcut(summonShortcutDraft)
    if (!shortcut) { setSummonStatus({ enabled: settings.summonEnabled, registered: false, shortcut: settings.summonShortcut, error: t(UNUSABLE_SHORTCUT) }); return }
    setSummonShortcutDraft(shortcut)
    store({ ...settings, summonShortcut: shortcut })
  }
  const commitAutoTypeShortcut = () => {
    const shortcut = normalizeGlobalShortcut(autoTypeShortcutDraft)
    if (!shortcut) { setAutoTypeStatus({ enabled: settings.autoTypeEnabled, registered: false, shortcut: settings.autoTypeShortcut, error: t(UNUSABLE_SHORTCUT) }); return }
    setAutoTypeShortcutDraft(shortcut)
    store({ ...settings, autoTypeShortcut: shortcut })
  }
  const commitShortcut = () => {
    const shortcut = normalizeGlobalShortcut(shortcutDraft)
    if (!shortcut) { setStatus({ enabled: settings.enabled, registered: false, shortcut: settings.shortcut, error: t(UNUSABLE_SHORTCUT) }); return }
    setShortcutDraft(shortcut)
    store({ ...settings, shortcut })
  }

  const changeWindowsHello = async (checked: boolean) => {
    setHelloError(''); setHelloNotice('')
    if (checked) { setHelloFormOpen(true); return }
    if (!windowsHello?.enabled) { setHelloFormOpen(false); setHelloPassphrase(''); setHelloKeyFile(null); return }
    if (!windowsHello.onDisable) return
    setHelloBusy(true)
    try {
      await windowsHello.onDisable()
      setHelloFormOpen(false); setHelloPassphrase(''); setHelloKeyFile(null)
      setHelloNotice(t('Windows Hello で開く設定を切りました。'))
    } catch { setHelloError(t('Windows Hello の鍵を消せませんでした。もう一度試してください。')) }
    finally { setHelloBusy(false) }
  }

  const enableWindowsHello = async (event: React.FormEvent) => {
    event.preventDefault()
    if (!windowsHello?.onEnable || !helloPassphrase || !helloKeyFile || helloBusy) return
    setHelloBusy(true); setHelloError(''); setHelloNotice('')
    try {
      const keyFile = JSON.parse(await helloKeyFile.text()) as unknown
      await windowsHello.onEnable(helloPassphrase, keyFile)
      setHelloFormOpen(false); setHelloPassphrase(''); setHelloKeyFile(null)
      setHelloNotice(t('Windows Hello で開けるようにしました。'))
    } catch (error) { setHelloError(windowsHelloEnableErrorMessage(error)) }
    finally { setHelloBusy(false) }
  }

  return <section className="desktop-security-settings" aria-labelledby="quick-access-settings-title">
    <h3 id="quick-access-settings-title">{t('すぐ呼べる検索')}</h3>
    <label><input type="checkbox" role="checkbox" aria-label={t('全体の近道キーを使う')} checked={settings.enabled} onChange={event => store({ ...settings, enabled: event.target.checked })} />
      <span><strong>{t('どのアプリからでも近道キーで検索を開く')}</strong><small>{t('本体の窓を小さな検索へ切り替え、閉じると元の大きさと前のアプリへ戻ります。この端末だけの設定です。')}</small></span></label>
    <label className="quick-access-shortcut"><span><strong>{t('全体の近道キー')}</strong><small>{t('Ctrl・Alt・Shift・Win と、英数字・Space・F1〜F12 を「+」でつなぎます。')}</small></span>
      <input type="text" value={shortcutDraft} aria-label={t('すぐ呼べる検索の近道キー')} disabled={!settings.enabled}
        onChange={event => setShortcutDraft(event.target.value)} onBlur={commitShortcut}
        onKeyDown={event => { if (event.key === 'Enter') { event.preventDefault(); event.currentTarget.blur() } }} /></label>
    <p role="status" aria-label={t('全体の近道キーの状態')} className={status?.error ? 'breach-error' : ''}>{
      !settings.enabled ? t('全体の近道キーは切っています。') : status?.registered ? t('{shortcut} を Windows に登録しています。', { shortcut: status.shortcut }) :
        status?.error ? nativeText(status.error) : t('Windows への登録状態を確認しています。')
    }</p>
    <label><input type="checkbox" role="checkbox" aria-label={t('Auto-Typeの全体の近道キーを使う')} checked={settings.autoTypeEnabled} onChange={event => store({ ...settings, autoTypeEnabled: event.target.checked })} />
      <span><strong>{t('どのアプリへも Auto-Type する')}</strong><small>{t('前に使っていた窓の題に合う項目を選び、ID・Tab・パスワード・Enter を打ち込みます。この端末だけの設定です。')}</small></span></label>
    <label className="quick-access-shortcut"><span><strong>{t('Auto-Type の近道キー')}</strong><small>{t('既定は Ctrl+Alt+A です。同じ形式で変えられます。')}</small></span>
      <input type="text" value={autoTypeShortcutDraft} aria-label={t('Auto-Typeの近道キー')} disabled={!settings.autoTypeEnabled}
        onChange={event => setAutoTypeShortcutDraft(event.target.value)} onBlur={commitAutoTypeShortcut}
        onKeyDown={event => { if (event.key === 'Enter') { event.preventDefault(); event.currentTarget.blur() } }} /></label>
    <p role="status" aria-label={t('Auto-Typeの全体の近道キーの状態')} className={autoTypeStatus?.error ? 'breach-error' : ''}>{
      !settings.autoTypeEnabled ? t('Auto-Type の全体の近道キーは切っています。') : autoTypeStatus?.registered ? t('{shortcut} を Auto-Type 用に登録しています。', { shortcut: autoTypeStatus.shortcut }) :
        autoTypeStatus?.error ? nativeText(autoTypeStatus.error) : t('Auto-Type の近道キーを Windows へ登録できるか確認しています。')
    }</p>
    <label><input type="checkbox" role="checkbox" aria-label={t('金庫の窓を開く近道キーを使う')} checked={settings.summonEnabled} onChange={event => store({ ...settings, summonEnabled: event.target.checked })} />
      <span><strong>{t('どのアプリからでも金庫の窓を開く')}</strong><small>{t('しまった窓や後ろに隠れた窓を前に出します。この端末だけの設定です。')}</small></span></label>
    <label className="quick-access-shortcut"><span><strong>{t('金庫の窓を開く近道キー')}</strong><small>{t('既定は Ctrl+Shift+K です。同じ形式で変えられます。')}</small></span>
      <input type="text" value={summonShortcutDraft} aria-label={t('金庫の窓を開く近道キー')} disabled={!settings.summonEnabled}
        onChange={event => setSummonShortcutDraft(event.target.value)} onBlur={commitSummonShortcut}
        onKeyDown={event => { if (event.key === 'Enter') { event.preventDefault(); event.currentTarget.blur() } }} /></label>
    <p role="status" aria-label={t('金庫の窓を開く近道キーの状態')} className={summonStatus?.error ? 'breach-error' : ''}>{
      !settings.summonEnabled ? t('金庫の窓を開く近道キーは切っています。') : summonStatus?.registered ? t('{shortcut} を Windows に登録しています。', { shortcut: summonStatus.shortcut }) :
        summonStatus?.error ? nativeText(summonStatus.error) : t('Windows への登録状態を確認しています。')
    }</p>
    <h3>{t('窓をしまった時')}</h3>
    <label><input type="checkbox" role="checkbox" aria-label={t('最小化したら金庫をロックする')} checked={settings.lockOnMinimize} onChange={event => store({ ...settings, lockOnMinimize: event.target.checked })} />
      <span><strong>{t('最小化したら金庫をロックする')}</strong><small>{t('最小化すると、既存のロック処理で解錠中の鍵とコピー中の秘密を消します。窓はそのまま残ります。')}</small></span></label>
    <label><input type="checkbox" role="checkbox" aria-label={t('トレイにしまったら金庫をロックする')} checked={settings.lockOnTray} onChange={event => store({ ...settings, lockOnTray: event.target.checked })} />
      <span><strong>{t('トレイにしまったら金庫をロックする')}</strong><small>{t('閉じるボタンでトレイへ隠す時に、既存のロック処理で解錠中の鍵とコピー中の秘密を消します。')}</small></span></label>
    {windowsHello && <><h3>Windows Hello</h3>
      <label><input type="checkbox" role="checkbox" aria-label={t('Windows Hello で開く')} checked={windowsHello.enabled || helloFormOpen}
        disabled={helloBusy || windowsHello.availability !== 'available' || (windowsHello.enabled ? !windowsHello.onDisable : !windowsHello.onEnable)}
        onChange={event => void changeWindowsHello(event.target.checked)} />
        <span><strong>{t('Windows Hello で開く')}</strong><small>{t('指紋・顔・PIN の確認でこの金庫を開きます。自動では始めません。この端末だけの設定です。')}</small></span></label>
      {windowsHello.availability === 'checking' && <p role="status">{t('Windows Hello を使えるか確認しています。')}</p>}
      {windowsHello.availability === 'unavailable' && <p className="breach-error" role="status">{windowsHello.unavailableReason ?? t('この端末では Windows Hello を使えません。Windows の設定を確認してください。')}</p>}
      {(helloFormOpen || windowsHello.enabled) && <div className="breach-result warning">
        {t('この設定では、同じ PC の悪意あるプログラムが Windows Hello の確認を出すことを防げません。不意に出た確認を通すと、金庫を開かれるおそれがあります。')}
        {' '}{t('金庫を開こうとしていないときに出た Windows Hello の確認は、取り消してください。')}
      </div>}
      {helloFormOpen && !windowsHello.enabled && <form className="windows-hello-enrollment" onSubmit={event => void enableWindowsHello(event)}>
        <p>{t('今の二つの鍵を入れ直し、この金庫専用の Windows Hello の鍵を作ります。')}</p>
        <label>{t('金庫パスフレーズ')}<input type="password" value={helloPassphrase} autoComplete="current-password" onChange={event => setHelloPassphrase(event.target.value)} /></label>
        <label className={`keyfile-drop ${helloKeyFile ? 'has-file' : ''}`}><span>{helloKeyFile?.name ?? t('解錠に使う key ファイルを選ぶ')}</span><small>{t('.kvkey ファイル')}</small>
          <input type="file" accept=".kvkey,application/json" onChange={event => setHelloKeyFile(event.target.files?.[0] ?? null)} /></label>
        <div className="windows-hello-enrollment-actions"><button type="submit" className="secondary" disabled={!helloPassphrase || !helloKeyFile || helloBusy}>{helloBusy ? t('確認しています…') : t('Windows Hello を設定する')}</button>
          <button type="button" className="text-button" disabled={helloBusy} onClick={() => { setHelloFormOpen(false); setHelloPassphrase(''); setHelloKeyFile(null); setHelloError('') }}>{t('取り消す')}</button></div>
      </form>}
      {helloError && <p className="breach-error" role="alert">{helloError}</p>}
      {helloNotice && <p role="status">{helloNotice}</p>}
    </>}
  </section>
}
