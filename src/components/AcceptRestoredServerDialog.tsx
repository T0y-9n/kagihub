import { useEffect, useRef, useState } from 'react'
import { t } from '../i18n'
import type { VaultSession } from '../storage/vaultPersistence'
import {
  prepareRestoredServerAcceptance,
  type RestoredServerAcceptance,
  type RestoredServerChoices,
} from '../sync/vaultSync'
import { RepromptDialog } from './RepromptDialog'
import { SyncConflictDialog } from './SyncConflictDialog'

/** Asks the owner for the unlock credentials, then for every item both sides changed, and commits once. */
export function AcceptRestoredServerDialog({ session, onCommit, onClose }: {
  session: VaultSession
  onCommit: (acceptance: RestoredServerAcceptance, choices: RestoredServerChoices) => Promise<void>
  onClose: () => void
}) {
  const [acceptance, setAcceptance] = useState<RestoredServerAcceptance | null>(null)
  const [choices, setChoices] = useState<RestoredServerChoices>({})
  // Closing the dialog while the server is being read means the owner changed their mind.
  const open = useRef(true)
  useEffect(() => { open.current = true; return () => { open.current = false } }, [])

  if (!acceptance) return <RepromptDialog title={t('控えから戻したサーバーを受け入れる')} label={t('受け入れる前の本人確認')}
    hint={t('サーバーの今の中身を、同期の新しい基準にします。この端末にある新しい内容は残り、次の同期でサーバーへ送ります。両方で違う項目は、残す側を選べます。サーバーを控えから戻した覚えがない時は、受け入れないでください。')}
    onPassphrase={async (passphrase, keyFile) => {
      const prepared = await prepareRestoredServerAcceptance(session, passphrase, keyFile)
      if (!prepared) return false
      if (!open.current) return true
      if (prepared.conflicts.length) setAcceptance(prepared)
      else await onCommit(prepared, {})
      return true
    }}
    onClose={onClose} />

  // Both spaces can hold an item with the same ID, so each space is asked about on its own.
  const space = acceptance.spaces.find((kind) => !choices[kind] && acceptance.conflicts.some((conflict) => conflict.space === kind))
    ?? acceptance.conflicts.at(-1)!.space
  return <SyncConflictDialog key={space} conflicts={acceptance.conflicts.filter((conflict) => conflict.space === space)}
    onResolve={async (selected) => {
      const all = { ...choices, [space]: selected }
      if (acceptance.conflicts.every((conflict) => all[conflict.space])) await onCommit(acceptance, all)
      else setChoices(all)
    }}
    onClose={onClose} />
}
