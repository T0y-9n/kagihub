import { isTauri } from '@tauri-apps/api/core'
import { fromBase64Url, toBase64Url } from '../../core'
import { desktopMyNumberCardReader } from '../../desktop/myNumberCardReader'
import { canReachBrowserExtension, getBrowserExtensionId, requestMyNumberCard } from '../../integrations/browserExtension'
import { myNumberCardReaderErrorFromCode, type MyNumberCardReader } from './myNumberCardUnlock'

/** The browser reads the card through the Key Vault extension and the desktop app installed on the same PC. */
export function browserMyNumberCardReader(): MyNumberCardReader | null {
  if (!canReachBrowserExtension() || !getBrowserExtensionId()) return null
  return {
    async certificate() {
      const answer = await requestMyNumberCard({ op: 'certificate' })
      if (!answer.ok) throw myNumberCardReaderErrorFromCode(answer.error)
      return fromBase64Url(answer.certificate)
    },
    async sign(message, pin) {
      const answer = await requestMyNumberCard({ op: 'sign', message: toBase64Url(message), pin })
      if (!answer.ok) throw myNumberCardReaderErrorFromCode(answer.error)
      if (!answer.signature) throw myNumberCardReaderErrorFromCode('CARD_ERROR')
      return { signature: fromBase64Url(answer.signature), certificate: fromBase64Url(answer.certificate) }
    },
  }
}

/** The desktop app talks to the card itself; the browser goes through the extension. */
export function myNumberCardReader(): MyNumberCardReader | null {
  return isTauri() ? desktopMyNumberCardReader() : browserMyNumberCardReader()
}
