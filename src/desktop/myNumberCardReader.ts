import { invoke, isTauri } from '@tauri-apps/api/core'
import { fromBase64Url, toBase64Url } from '../core'
import { myNumberCardReaderErrorFromCode, type MyNumberCardReader } from '../features/security/myNumberCardUnlock'

/**
 * The desktop app reads the My Number card through Windows' smart-card service (src-tauri/src/my_number_card.rs).
 * The Rust side signs only Key Vault challenges, so this reader cannot be used to log in to another service.
 */
export function desktopMyNumberCardReader(): MyNumberCardReader | null {
  if (!isTauri()) return null
  return {
    async certificate() {
      try { return fromBase64Url(await invoke<string>('my_number_card_certificate')) }
      catch (error) { throw myNumberCardReaderErrorFromCode(error) }
    },
    async sign(message, pin) {
      try {
        const signed = await invoke<{ signature: string; certificate: string }>('my_number_card_sign', { message: toBase64Url(message), pin })
        return { signature: fromBase64Url(signed.signature), certificate: fromBase64Url(signed.certificate) }
      } catch (error) { throw myNumberCardReaderErrorFromCode(error) }
    },
  }
}
