import { StrictMode } from 'react'
import { createRoot } from 'react-dom/client'
import { isTauri } from '@tauri-apps/api/core'
import './index.css'
import App from './App.tsx'
import { AppErrorBoundary } from './components/AppErrorBoundary'
import { installDialogKeys } from './components/dialogKeys'
import { PwaUpdateProvider } from './integrations/pwaUpdate'
import { markStartup } from './desktop/startupTiming'
import { initLocale } from './i18n'
import { followUiLanguage } from './desktop/uiLanguage'
import { installFileDropGuard } from './features/vault/attachmentDrop'
import { applySavedCaptureProtection } from './desktop/captureProtection'

// Choose the language before the first render (the device setting, else the OS language).
initLocale()
// The tray, dialogs and notifications that the desktop draws use the same language.
followUiLanguage()

// The bundle has been fetched, parsed and evaluated up to here.
markStartup('main')

// A file dropped outside the edit dialog's attachments section is refused, never opened in the window.
installFileDropGuard(window)

// Tab and Escape behave the same in every dialog.
installDialogKeys(window)

// Keeps the window out of screen capture (or shows it, if the person chose so) before anything is drawn.
applySavedCaptureProtection()

const app = isTauri() ? <App /> : <PwaUpdateProvider><App /></PwaUpdateProvider>

createRoot(document.getElementById('root')!).render(
  <StrictMode>
    <AppErrorBoundary>{app}</AppErrorBoundary>
  </StrictMode>,
)
