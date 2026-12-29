import { useState } from 'react'
import { createRoot } from 'react-dom/client'
import '../src/App.css'
import { DetailPane } from '../src/components/DetailPane'
import type { VaultEntry } from '../src/features/vault/types'

declare global {
  interface Window {
    wifiConnectionQrTest: {
      enterprise: () => void
      lock: () => void
      outside: () => string[]
      revoke: () => void
      unlock: () => void
    }
  }
}

function entry(id: string, targetId: string, security: string): VaultEntry {
  return {
    id, parentId: null, kind: 'wifi', title: '作業場の無線', description: '', environment: 'lan', ownerLabel: '',
    url: '', tags: [], favorite: false, updatedAt: new Date(0).toISOString(), space: 'personal',
    fields: [
      { id: crypto.randomUUID(), label: 'ネットワーク名（SSID）', purpose: 'wifi-ssid', value: '作業場', sensitive: false, autofill: false },
      { id: crypto.randomUUID(), label: '暗号の方式', purpose: 'wifi-security', value: security, sensitive: false, autofill: false },
      { id: crypto.randomUUID(), label: 'Wi-Fiのパスワード', purpose: 'wifi-password', value: `{REF:P@I:${targetId}}`, sensitive: true, autofill: false },
    ],
  }
}

export function Host() {
  const [identity] = useState(() => ({ sourceId: crypto.randomUUID(), targetId: crypto.randomUUID(), secret: crypto.randomUUID() }))
  const [allowed, setAllowed] = useState(true)
  const [locked, setLocked] = useState(false)
  const [security, setSecurity] = useState('WPA2/WPA3-Personal')
  const current = entry(identity.sourceId, identity.targetId, security)
  const target: VaultEntry = {
    ...entry(identity.targetId, identity.sourceId, 'なし'), kind: 'login', title: '参照先',
    fields: [{ id: crypto.randomUUID(), label: 'パスワード', purpose: 'password', value: identity.secret, sensitive: true, autofill: true }],
  }
  const entries = [current, target]
  window.wifiConnectionQrTest = {
    enterprise: () => { setSecurity('WPA2-Enterprise'); setAllowed(true); setLocked(false) },
    lock: () => setLocked(true),
    revoke: () => setAllowed(false),
    unlock: () => { setSecurity('WPA2/WPA3-Personal'); setLocked(false) },
    outside: () => [...document.querySelectorAll('.wifi-connection-qr-section, .wifi-connection-qr-visual')].flatMap((node) => {
      const box = node.getBoundingClientRect()
      return box.left < 0 || box.right > innerWidth || box.top < 0 || box.bottom > innerHeight ? [node.className] : []
    }),
  }
  if (locked) return <main className="boot-screen"><p>施錠中</p></main>
  return <div className="app-shell mode-simple">
    <header className="topbar" />
    <nav className="contextbar" />
    <main className="workspace mobile-detail">
      <aside className="pane tree-pane" />
      <section className="pane list-pane" />
      <DetailPane entry={current} allEntries={entries} mode="simple" onEdit={() => undefined} onDelete={() => undefined}
        canUseReference={(candidate) => allowed || candidate.id !== identity.targetId} />
    </main>
    <footer />
  </div>
}

createRoot(document.querySelector('#root')!).render(<Host />)
