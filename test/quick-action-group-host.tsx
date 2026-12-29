import { useState } from 'react'
import { createRoot } from 'react-dom/client'
import { Menu } from 'lucide-react'
import '../src/App.css'
import { QuickActionGroup } from '../src/components/QuickActionGroup'

declare global {
  interface Window {
    quickActionGroupTest: { reset: () => void }
  }
}

export function Host() {
  const [open, setOpen] = useState(false)
  const [called, setCalled] = useState(0)

  return <>
    <QuickActionGroup id="test-actions" label="操作" icon={<Menu size={17} />} open={open} onOpenChange={setOpen}>
      <button type="button" onClick={() => setCalled(value => value + 1)}>一番目</button>
      <button type="button">二番目</button>
      <button type="button">三番目</button>
    </QuickActionGroup>
    <button id="outside" type="button">外側</button>
    <output id="called">{called}</output>
  </>
}

const root = createRoot(document.querySelector('#root')!)
let generation = 0
const render = () => root.render(<Host key={generation++} />)
window.quickActionGroupTest = { reset: render }
render()
