import { fromBase64Url, sha256, toBase64Url } from '../../core/encoding'
import { SERVER_INSTALL_DEST_RE } from '../vault/serverInstallDest'
import { t } from '../../i18n/translate.ts'

export interface InstallHostPin {
  id: string
  destination: string
  publicKey: string
  replaces: string[]
}

const uuid = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/u
const publicKeyPattern = /^(?:ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp(?:256|384|521)) [A-Za-z0-9+/]+={0,2}$/u

export function isInstallHostPublicKey(value: unknown): value is string {
  return typeof value === 'string' && value.length <= 4096 && !/[\r\n]/u.test(value) && publicKeyPattern.test(value)
}

export async function installHostFingerprint(publicKey: string): Promise<string> {
  const wire = publicKey.split(' ')[1]!.replaceAll('+', '-').replaceAll('/', '_').replace(/=+$/u, '')
  const digest = await sha256(fromBase64Url(wire))
  return `SHA256:${toBase64Url(digest).replaceAll('-', '+').replaceAll('_', '/')}`
}

export function serverInstallSuccessNotice(destination: string, label: string, migrated: boolean): string {
  const installed = t('{destination} へ {label} を配置しました。', { destination, label })
  return migrated ? t('既知の SSH ホスト鍵を金庫に自動で固定しました。{installed}', { installed }) : installed
}

export function readInstallHostPins(value: unknown): InstallHostPin[] {
  if (!Array.isArray(value)) return []
  return value.filter((pin): pin is InstallHostPin => pin && typeof pin === 'object' &&
    typeof pin.id === 'string' && uuid.test(pin.id) && typeof pin.destination === 'string' &&
    SERVER_INSTALL_DEST_RE.test(pin.destination) && isInstallHostPublicKey(pin.publicKey) &&
    Array.isArray(pin.replaces) && pin.replaces.every((id: unknown) =>
      typeof id === 'string' && uuid.test(id) && id !== pin.id))
}

export function installHostPinHeads(pins: readonly InstallHostPin[], destination: string): InstallHostPin[] {
  const matching = pins.filter(pin => pin.destination === destination)
  const replaced = new Set(matching.flatMap(pin => pin.replaces))
  return matching.filter(pin => !replaced.has(pin.id)).sort((left, right) => left.id.localeCompare(right.id))
}
