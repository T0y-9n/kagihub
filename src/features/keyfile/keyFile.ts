import { generateKeyFile, type KeyFileV1 } from '../../core'

/** UI adapter: trajectory numbers are encoded as additional entropy for core. */
export async function createKeyFile(entropySamples: number[]): Promise<KeyFileV1> {
  const additionalEntropy = new TextEncoder().encode(entropySamples.join(','))
  return generateKeyFile(additionalEntropy)
}

export function downloadKeyFile(keyFile: KeyFileV1): void {
  const url = URL.createObjectURL(new Blob([JSON.stringify(keyFile, null, 2)], { type: 'application/json' }))
  const anchor = document.createElement('a')
  anchor.href = url
  anchor.download = `kagihub-${keyFile.keyId.slice(0, 8)}.kvkey`
  anchor.click()
  window.setTimeout(() => URL.revokeObjectURL(url), 1000)
}

export type { KeyFileV1 }
