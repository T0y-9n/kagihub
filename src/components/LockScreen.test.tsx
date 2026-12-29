import { renderToStaticMarkup } from 'react-dom/server'
import { expect, it } from 'vitest'
import { VaultSignerHolder } from '../core/deviceIdentity'
import { unlockLocalVault } from '../storage/vaultPersistence'
import { LockScreen, readKeyFile } from './LockScreen'

it('shows the signing deadline, approval count and signing stop action only while signing continues', () => {
  const holder = new VaultSignerHolder()
  const html = renderToStaticMarkup(<LockScreen onUnlock={unlockLocalVault} requests={[]}
    signing={{ endsAt: Date.UTC(2026, 11, 11, 8, 30), waiting: 2, stop: () => holder.clear() }} />)
  expect(html).toMatch(/アプリの署名は [\d:]+ まで続きます/u)
  expect(html).toContain('承認待ち 2 件')
  expect(html).toContain('今すぐ署名も止める')
  const stopped = renderToStaticMarkup(<LockScreen onUnlock={unlockLocalVault} requests={[]} />)
  expect(stopped).not.toContain('今すぐ署名も止める')
})

it('places the manual Windows Hello action before the passphrase field when a record exists', () => {
  const html = renderToStaticMarkup(<LockScreen onUnlock={unlockLocalVault} requests={[]} windowsHello={{ enabled: true }} />)
  const hello = html.indexOf('Windows Hello で開く')
  const passphrase = html.indexOf('金庫パスフレーズ')
  expect(hello).toBeGreaterThanOrEqual(0)
  expect(passphrase).toBeGreaterThan(hello)
})

// The recovery tools used to sit above the two-key "Unlock" button and read as part of that
// unlock. They go below it.
it('places the recovery sheet and recovery code tools below the two-key unlock button', () => {
  const html = renderToStaticMarkup(<LockScreen onUnlock={unlockLocalVault} requests={[]} />)
  const unlock = html.indexOf('type="submit"')
  expect(unlock).toBeGreaterThanOrEqual(0)
  for (const label of ['回復シートのQRを読み取る', '回復シートを印刷', '回復コードを手入力する']) {
    expect(html.indexOf(label), label).toBeGreaterThan(unlock)
  }
})

it('links the disabled print button to the key file hint', () => {
  const html = renderToStaticMarkup(<LockScreen onUnlock={unlockLocalVault} requests={[]} />)
  const printButton = html.match(/<button[^>]*>(?:(?!<\/button>).)*回復シートを印刷<\/button>/u)?.[0]
  const hintId = printButton?.match(/aria-describedby="([^"]+)"/u)?.[1]
  expect(printButton).toContain('disabled')
  expect(hintId).toBeTruthy()
  expect(html).toContain(`id="${hintId}">key ファイルを選ぶと印刷できます。`)
})

it('refuses a file far larger than any key file before reading it, and reads a normal one', async () => {
  await expect(readKeyFile(new File([new Uint8Array(1024 * 1024 + 1)], 'large.kvkey'))).rejects.toThrow('key ファイルが大きすぎます。')
  await expect(readKeyFile(new File(['{"keyId":"a"}'], 'small.kvkey'))).resolves.toEqual({ keyId: 'a' })
})
