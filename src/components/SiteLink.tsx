import { ExternalLink } from 'lucide-react'
import { useState, type ReactNode } from 'react'
import { openSitePage } from '../integrations/sitePage'
import { t } from '../i18n/index.ts'

/** A link to a fixed outside page. In the desktop app a plain target="_blank" has no browser to go to, so the shell opens it. */
export function SiteLink({ url, className, children }: { url: string; className?: string; children: ReactNode }) {
  const [failed, setFailed] = useState(false)
  return <><a className={className} href={url} target="_blank" rel="noreferrer" onClick={event => {
    event.preventDefault()
    setFailed(false)
    void openSitePage(url).catch(() => setFailed(true))
  }}>{children}<ExternalLink size={13} aria-hidden="true" /></a>
    {failed && <span className="form-error" role="status">{t('リンクを開けませんでした。')}</span>}
  </>
}
