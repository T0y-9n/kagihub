import { failureText } from '../i18n/failureText'
import { useEffect, useState } from 'react'
import { SPACE_DEFAULT_USER_NAME_MAX_CHARS, SPACE_DESCRIPTION_MAX_CHARS, type SpaceProfile } from '../features/vault/spaceProfile'
import type { SpaceKind } from '../features/vault/types'
import { t, tKey } from '../i18n/index.ts'

const SPACE_LABELS: Record<SpaceKind, string> = { shared: tKey('共有'), personal: tKey('個人') }

interface Props {
  profiles: Record<SpaceKind, SpaceProfile>
  /** Same rule as other shared-space settings: only an owner or manager changes the shared space. */
  canWriteShared: boolean
  onSave: (space: SpaceKind, profile: SpaceProfile) => Promise<void>
}

/** KeePass "Database Settings" for each space: a default user name for new logins and a short description. */
export function SpaceProfileSettings({ profiles, canWriteShared, onSave }: Props) {
  return <section className="space-profile-settings" aria-labelledby="space-profile-title">
    <h3 id="space-profile-title">{t('金庫の既定のユーザー名と説明')}</h3>
    <p>{t('新しいログインを作るとき、ユーザー名の欄が空ならその金庫の既定のユーザー名を入れます。前からある項目は変えません。')}</p>
    {(['shared', 'personal'] as const).map(space => <SpaceProfileForm key={space} space={space} profile={profiles[space]}
      locked={space === 'shared' && !canWriteShared} onSave={onSave} />)}
    {!canWriteShared && <p className="field-help">{t('共有の設定は管理者だけが変えられます。')}</p>}
  </section>
}

function SpaceProfileForm({ space, profile, locked, onSave }: { space: SpaceKind; profile: SpaceProfile; locked: boolean; onSave: Props['onSave'] }) {
  const [defaultUserName, setDefaultUserName] = useState(profile.defaultUserName)
  const [description, setDescription] = useState(profile.description)
  const [status, setStatus] = useState('')
  const [busy, setBusy] = useState(false)
  // Follow a profile that changed underneath (sync, import) while nothing is being typed here.
  useEffect(() => { setDefaultUserName(profile.defaultUserName); setDescription(profile.description) }, [profile.defaultUserName, profile.description])
  const changed = defaultUserName !== profile.defaultUserName || description !== profile.description
  const save = async () => {
    setBusy(true); setStatus('')
    try { await onSave(space, { defaultUserName, description }); setStatus(t('保存しました')) }
    catch (reason) { setStatus(failureText(reason, t('保存できませんでした'))) }
    finally { setBusy(false) }
  }
  const label = t(SPACE_LABELS[space])
  return <fieldset className="form-grid space-profile-form" aria-label={t('{label}の金庫の設定', { label })} disabled={locked || busy}>
    <legend>{label}</legend>
    <label>{t('既定のユーザー名')}<input value={defaultUserName} maxLength={SPACE_DEFAULT_USER_NAME_MAX_CHARS} autoComplete="off"
      onChange={event => setDefaultUserName(event.target.value)} /></label>
    <label>{t('説明')}<small>{t('（{SPACE_DESCRIPTION_MAX_CHARS}字まで）', { SPACE_DESCRIPTION_MAX_CHARS })}</small><input value={description} maxLength={SPACE_DESCRIPTION_MAX_CHARS} autoComplete="off"
      onChange={event => setDescription(event.target.value)} /></label>
    <button type="button" className="secondary" disabled={!changed} onClick={() => { void save() }}>{t('{label}の設定を保存', { label })}</button>
    {status && <small role="status">{status}</small>}
  </fieldset>
}
