import {
  Banknote, Building2, CloudCog, Code2, CreditCard, Folder, Gamepad2, Globe, HeartPulse, IdCard, KeyRound, StickyNote,
  Mail, MessagesSquare, Monitor, PenTool, Plane, PlayCircle, ShoppingCart, Terminal,
} from 'lucide-react'
import { useContext } from 'react'
import { ENTRY_ICON_LABELS, entryIconKind, type EntryIconKind } from '../features/vault/entryIcon'
import { iconChoice } from '../features/vault/iconCatalog'
import type { EntryKind, SpaceKind } from '../features/vault/types'
import { CustomIconContext, customIconKey } from './customIconContext'
import { t } from '../i18n'

const ICONS: Record<EntryIconKind, typeof KeyRound> = {
  group: Folder,
  note: StickyNote,
  card: CreditCard,
  identity: IdCard,
  license: Monitor,
  bank: Banknote,
  wifi: CloudCog,
  server: Terminal,
  env: Terminal,
  'client-certificate': IdCard,
  passkey: KeyRound,
  mail: Mail,
  money: CreditCard,
  shopping: ShoppingCart,
  government: Building2,
  network: CloudCog,
  cloud: Globe,
  social: MessagesSquare,
  code: Code2,
  media: PlayCircle,
  computer: Monitor,
  design: PenTool,
  game: Gamepad2,
  travel: Plane,
  health: HeartPulse,
  key: KeyRound,
}

interface Props {
  title: string
  url?: string | null
  kind: EntryKind
  /** The icon the person chose; an id this build does not know falls back to the guess. */
  icon?: string
  /** The picked image (SHA-256) and the space whose pool holds it; shown instead of any line icon. */
  customIcon?: string
  space?: SpaceKind
  size?: number
  className?: string
}

/** The one place an entry turns into an icon, so the tree and the list never disagree. */
export function EntryIcon({ title, url, kind, icon, customIcon, space, size = 18, className }: Props) {
  const sources = useContext(CustomIconContext)
  const picked = customIcon && space ? sources.get(customIconKey(space, customIcon)) : undefined
  // Same box as the line icon, so a row or the detail header never changes height.
  if (picked) return <img src={picked} width={size} height={size} alt={t('項目の絵柄')} draggable={false}
    className={['custom-entry-icon', className].filter(Boolean).join(' ')} />
  const chosen = iconChoice(icon)
  if (chosen) return <chosen.Icon size={size} className={className} aria-label={t(chosen.label)} />
  const iconKind = entryIconKind(title, url, kind)
  const Icon = ICONS[iconKind]
  return <Icon size={size} className={className} aria-label={t(ENTRY_ICON_LABELS[iconKind])} />
}
