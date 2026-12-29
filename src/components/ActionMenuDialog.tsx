import { Archive, ArrowLeftRight, Bot, Download, FileKey, Keyboard, KeyRound, PlugZap, Shield, ShieldCheck, Smartphone, UserCheck, UserPlus, UserX, X } from 'lucide-react'
import { useEffect, useRef } from 'react'
import { t } from '../i18n/index.ts'

export type ActionMenuTarget = 'import' | 'keepass-import' | 'space-migration' | 'extension' | 'app-deliveries' | 'organize' | 'backup' | 'pairing' | 'staff-provisioning' | 'owner-recovery' | 'staff-suspension' | 'owner-transfer' | 'receive-owner-transfer' | 'sync' | 'use-only-share' | 'use-only-received' | 'shortcuts'

export function ActionMenuDialog({ isOwner, onOpen, onClose }: {
  isOwner: boolean
  onOpen: (target: ActionMenuTarget) => void
  onClose: () => void
}) {
  const first = useRef<HTMLButtonElement>(null)
  useEffect(() => {
    first.current?.focus()
    const close = (event: KeyboardEvent) => { if (event.key === 'Escape') onClose() }
    window.addEventListener('keydown', close)
    return () => window.removeEventListener('keydown', close)
  }, [onClose])
  const open = (target: ActionMenuTarget) => onOpen(target)

  return <div className="modal-backdrop"><section className="modal action-menu-dialog" role="dialog" aria-modal="true" aria-label={t('鍵ハブの操作メニュー')}>
    <div className="modal-header"><div><span className="eyebrow">Ctrl + Shift + M</span><h2>{t('操作メニュー')}</h2></div><button type="button" className="icon-button" onClick={onClose} aria-label={t('閉じる')}><X /></button></div>
    <div className="action-menu-sections">
      <section><h3>{t('取り込み・日常ツール')}</h3><div className="action-menu-list">
        <button ref={first} type="button" onClick={() => open('import')}><Download /><span><strong>{t('他のアプリ・ブラウザから取り込む')}</strong><small>{t('書き出したログイン情報を端末内で取り込み')}</small></span></button>
        <button type="button" onClick={() => open('keepass-import')}><FileKey /><span><strong>{t('KeePassから取り込む')}</strong><small>{t('XMLまたはCSVを確認して統合')}</small></span></button>
        <button type="button" onClick={() => open('extension')}><PlugZap /><span><strong>{t('ブラウザ自動入力')}</strong><small>{t('Chrome・Edge拡張との接続')}</small></span></button>
        {isOwner && <button type="button" onClick={() => open('use-only-share')}><KeyRound /><span><strong>{t('自動入力専用で共有')}</strong><small>{t('相手に値は見せず、サイトへ入力だけ渡す')}</small></span></button>}
        <button type="button" onClick={() => open('use-only-received')}><ShieldCheck /><span><strong>{t('利用専用の共有')}</strong><small>{t('名称・分類・対象サイトだけを見る')}</small></span></button>
        <button type="button" onClick={() => open('app-deliveries')}><ShieldCheck /><span><strong>{t('アプリへの受け渡し履歴')}</strong><small>{t('常設許可・接続済みアプリ・結果を確認')}</small></span></button>
        <button type="button" onClick={() => open('organize')}><Bot /><span><strong>{t('AIに整理してもらう')}</strong><small>{t('入れ子や分類の提案を確認して反映')}</small></span></button>
        <button type="button" onClick={() => open('backup')}><Archive /><span><strong>{t('バックアップ')}</strong><small>{t('暗号化バックアップを保存・復元')}</small></span></button>
        <button type="button" onClick={() => open('shortcuts')}><Keyboard /><span><strong>{t('キーボードの近道')}</strong><small>{t('よく使う操作のキーを確認')}</small></span></button>
      </div></section>
      <section><h3>{t('管理・移行')}</h3><div className="action-menu-list">
        <button type="button" onClick={() => open('sync')}><Shield /><span><strong>{t('同期設定')}</strong><small>{t('サーバーとの接続と現在の同期状態')}</small></span></button>
        <button type="button" onClick={() => open('space-migration')}><ArrowLeftRight /><span><strong>{t('スペースを一括で移す')}</strong><small>{t('共有・個人の既存項目を移行')}</small></span></button>
        {isOwner ? <>
          <button type="button" onClick={() => open('pairing')}><Smartphone /><span><strong>{t('端末を追加・管理')}</strong><small>{t('別端末の追加、再接続、失効')}</small></span></button>
          <button type="button" onClick={() => open('staff-provisioning')}><UserPlus /><span><strong>{t('スタッフを招待')}</strong><small>{t('新しい利用者の初回登録')}</small></span></button>
          <button type="button" onClick={() => open('owner-recovery')}><UserCheck /><span><strong>{t('スタッフ・退職時の引継ぎ')}</strong><small>{t('必要な個人金庫を確認')}</small></span></button>
          <button type="button" onClick={() => open('staff-suspension')}><UserX /><span><strong>{t('退職・利用停止')}</strong><small>{t('対象スタッフの利用を停止')}</small></span></button>
          <button type="button" onClick={() => open('owner-transfer')}><KeyRound /><span><strong>{t('管理者を移譲')}</strong><small>{t('単独管理者を既存スタッフへ交代')}</small></span></button>
        </> : <button type="button" onClick={() => open('receive-owner-transfer')}><KeyRound /><span><strong>{t('管理者移譲を受ける')}</strong><small>{t('現管理者から受け取ったJSONを読み込む')}</small></span></button>}
      </div></section>
    </div>
  </section></div>
}
