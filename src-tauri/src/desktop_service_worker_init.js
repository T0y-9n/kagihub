;(function disableDesktopServiceWorker() {
  if (window.location.origin !== 'https://tauri.localhost') return

  const serviceWorker = window.navigator.serviceWorker
  if (!serviceWorker) return

  serviceWorker.register = function registerDesktopServiceWorker() {
    return Promise.reject(new DOMException('Desktop service workers are disabled', 'AbortError'))
  }

  const controllerScript = serviceWorker.controller
    ? new URL(serviceWorker.controller.scriptURL, window.location.origin)
    : null
  const controlledByDesktopWorkbox = controllerScript?.origin === window.location.origin
    && controllerScript.pathname === '/sw.js'
  const reloadGuard = 'key-vault-desktop-service-worker-recovery'
  void (async () => {
    try {
      const registrations = await serviceWorker.getRegistrations()
      const desktopWorkboxRegistrations = registrations.filter((registration) => {
        const scope = new URL(registration.scope)
        if (scope.origin !== window.location.origin || scope.pathname !== '/') return false
        return [registration.active, registration.waiting, registration.installing]
          .filter(Boolean)
          .some((worker) => {
            const script = new URL(worker.scriptURL, scope)
            return script.origin === window.location.origin && script.pathname === '/sw.js'
          })
      })
      await Promise.all(desktopWorkboxRegistrations.map((registration) => registration.unregister()))

      try {
        const desktopPrecacheName = `workbox-precache-v2-${window.location.origin}/`
        const cacheNames = await window.caches.keys()
        if (cacheNames.includes(desktopPrecacheName)) await window.caches.delete(desktopPrecacheName)
      } catch (error) {
        console.error('[KagiHub] Workbox precache cleanup failed', error)
      }

      if (controlledByDesktopWorkbox) {
        if (window.sessionStorage.getItem(reloadGuard) !== '1') {
          window.sessionStorage.setItem(reloadGuard, '1')
          window.location.reload()
        }
      } else {
        window.sessionStorage.removeItem(reloadGuard)
      }
    } catch (error) {
      console.error('[KagiHub] Desktop service worker cleanup failed', error)
    }
  })()
})()
