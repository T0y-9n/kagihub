import { invoke, isTauri } from '@tauri-apps/api/core'
import { DownloadCloud, X } from 'lucide-react'
import { useEffect, useState } from 'react'
import { version } from '../../package.json'
import { isReleaseCheckDue, knownRelease, readReleaseNotice, releaseToAnnounce, updateReleaseNotice } from '../features/updates/releaseNotice'
import { t } from '../i18n'
import { openSitePage } from '../integrations/sitePage'
import { SiteLink } from './SiteLink'

const LOOK_AGAIN_MS = 60 * 60 * 1000

export type ReleaseCheckResult = 'IDLE' | 'CHECKING' | 'CURRENT' | 'FAILED'

/** The download page of this build, or null in the web version, the company build and a build without an address. */
function useReleasePage(): string | null {
  const [page, setPage] = useState<string | null>(null)
  useEffect(() => {
    if (!isTauri()) return
    let live = true
    void invoke<string | null>('release_notice_page')
      .then(value => { if (live) setPage(value) })
      .catch(error => console.warn('[KagiHub] release notice is off', error))
    return () => { live = false }
  }, [])
  return page
}

async function checkRelease() {
  const latest = await invoke<string | null>('release_notice_check')
  return updateReleaseNotice({ checkedAt: Date.now(), current: version, latest })
}

export function ReleaseNoticeToast({ version, onOpen, onDismiss }: { version: string; onOpen: () => void; onDismiss: () => void }) {
  return <div className="update-toast" role="status" aria-live="polite"><DownloadCloud size={20} aria-hidden="true" />
    <div><strong>{t('新しいバージョンがあります')}</strong><span>{t('バージョン {version}', { version })}</span></div>
    <button className="text-button" type="button" onClick={onOpen}>{t('ダウンロードのページを開く')}</button>
    <button className="icon-button" type="button" onClick={onDismiss} aria-label={t('閉じる')}><X size={17} aria-hidden="true" /></button>
  </div>
}

/** Looks once a day while the vault is open. A failed look stays silent and is tried again an hour later. */
export function ReleaseNotice() {
  const page = useReleasePage()
  const [state, setState] = useState(readReleaseNotice)
  const [openFailed, setOpenFailed] = useState(false)
  useEffect(() => {
    if (!page) return
    let live = true
    const look = () => {
      const saved = readReleaseNotice()
      if (live) setState(saved)
      if (isReleaseCheckDue(saved, Date.now())) {
        void checkRelease().then(next => { if (live) setState(next) })
          .catch(error => console.warn('[KagiHub] release check failed', error))
      }
    }
    look()
    const timer = setInterval(look, LOOK_AGAIN_MS)
    return () => { live = false; clearInterval(timer) }
  }, [page])

  const latest = page ? releaseToAnnounce(state, version) : null
  if (!page || !latest) return null
  const dismiss = () => {
    const closed = { dismissed: latest }
    try { setState(updateReleaseNotice(closed)) } catch { setState({ ...state, ...closed }) }
  }
  if (openFailed) return <div className="update-toast" role="alert"><div><span>{t('リンクを開けませんでした。')}</span></div>
    <button className="icon-button" type="button" onClick={() => setOpenFailed(false)} aria-label={t('閉じる')}><X size={17} aria-hidden="true" /></button></div>
  return <ReleaseNoticeToast version={latest} onDismiss={dismiss} onOpen={() => { void openSitePage(page).catch(() => setOpenFailed(true)) }} />
}

export function ReleaseNoticeSection({ page, latest, auto, result, saveFailed, onAutoChange, onCheck }: {
  page: string
  latest: string | null
  auto: boolean
  result: ReleaseCheckResult
  saveFailed?: boolean
  onAutoChange: (auto: boolean) => void
  onCheck: () => void
}) {
  return <section className="release-notice-settings" aria-labelledby="release-notice-title">
    <h4 id="release-notice-title">{t('新しい版のお知らせ')}</h4>
    <label><input type="checkbox" checked={auto} onChange={event => onAutoChange(event.target.checked)} />
      <span><strong>{t('新しい版が出たら知らせる')}</strong><small>{t('金庫を開いている間、1 日 1 回 GitHub を見ます。版の番号や金庫の中身は送りません。')}</small></span></label>
    {latest && <p><SiteLink className="url-link" url={page}>{t('バージョン {version} をダウンロードするページを開く', { version: latest })}</SiteLink></p>}
    <p><button type="button" className="secondary" disabled={result === 'CHECKING'} onClick={onCheck}>{result === 'CHECKING' ? t('確かめています…') : t('今すぐ確かめる')}</button></p>
    <p role="status">{result === 'CURRENT' ? t('お使いの版が最新です。') : result === 'FAILED' ? t('新しい版を確かめられませんでした。通信できるか見てから、もう一度押してください。') : ''}</p>
    {saveFailed && <p className="form-error" role="alert">{t('この端末に設定を保存できませんでした。')}</p>}
  </section>
}

export function ReleaseNoticeSettings() {
  const page = useReleasePage()
  const [state, setState] = useState(readReleaseNotice)
  const [result, setResult] = useState<ReleaseCheckResult>('IDLE')
  const [saveFailed, setSaveFailed] = useState(false)
  if (!page) return null
  return <ReleaseNoticeSection page={page} latest={knownRelease(state, version)} auto={state.auto} result={result} saveFailed={saveFailed}
    onAutoChange={auto => {
      try { setState(updateReleaseNotice({ auto })); setSaveFailed(false) } catch { setSaveFailed(true) }
    }}
    onCheck={() => {
      setResult('CHECKING')
      void checkRelease().then(next => { setState(next); setResult(next.latest ? 'IDLE' : 'CURRENT') }).catch(() => setResult('FAILED'))
    }} />
}
