// The page served at /s/<id>. The format and the opening code live in share-format.js, which the vault imports too.
import { openShareLink, readShareMeta, ShareOpenError } from './share-format.js'
import { errorText, fieldName, locale, text, translatePage } from './receiver-text.js'

export * from './share-format.js'

// ---- The page ----------------------------------------------------------------------------------

function startPage() {
  const app = document.getElementById('share-app')
  if (!app) return
  translatePage(app)
  const link = location.href
  const hasKey = location.hash.length > 1
  // The key leaves the address bar at once: it stays only in this page's memory.
  history.replaceState(null, '', location.pathname)
  const status = document.getElementById('share-status')
  const form = document.getElementById('share-form')
  const passRow = document.getElementById('share-pass-row')
  const button = form.querySelector('button[type=submit]')
  const showError = message => {
    let alert = app.querySelector('[role=alert]')
    if (!alert) { alert = document.createElement('p'); alert.setAttribute('role', 'alert'); alert.className = 'share-error'; form.before(alert) }
    alert.textContent = message
  }
  async function retryWhenReady(operation) {
    for (;;) {
      try {
        status.classList.remove('share-cooldown')
        return await operation()
      } catch (error) {
        if (!(error instanceof ShareOpenError) || !error.pause) throw error
        const { retryAfterSeconds, needsPassphrase } = error.pause
        if (needsPassphrase !== undefined) passRow.hidden = !needsPassphrase
        status.classList.add('share-cooldown')
        const deadline = performance.now() + retryAfterSeconds * 1000
        let remaining = deadline - performance.now()
        while (remaining > 0) {
          status.textContent = text('鍵ハブ: 受け取りを一時的に止めています。{seconds} 秒後にもう一度開いてください', { seconds: Math.ceil(remaining / 1000) })
          await new Promise(resolve => setTimeout(resolve, Math.min(1000, remaining)))
          remaining = deadline - performance.now()
        }
      }
    }
  }

  let meta
  async function loadMeta() {
    try {
      meta = await retryWhenReady(() => {
        status.textContent = text('確かめています…')
        return readShareMeta(link)
      })
      passRow.hidden = !meta.needsPassphrase
      status.textContent = text('開くと残りの回数が 1 つ減ります。期限: {date}', { date: new Date(meta.expiresAt).toLocaleString(locale === 'ja' ? 'ja-JP' : navigator.language) })
      button.disabled = false
    } catch (error) {
      form.hidden = true
      status.textContent = ''
      showError(error instanceof ShareOpenError ? errorText(error.message) : text('置き場に届きません'))
    }
  }

  const passphraseInput = form.elements.namedItem('passphrase')
  form.addEventListener('submit', async event => {
    event.preventDefault()
    if (!meta || button.disabled || form.hidden) return
    button.disabled = true
    passphraseInput.readOnly = true
    app.querySelector('[role=alert]')?.remove()
    const passphrase = passphraseInput.value
    try {
      const opened = await retryWhenReady(() => {
        status.textContent = text('開いています…')
        return openShareLink(link, { passphrase, argon2id: globalThis.hashwasm.argon2id, meta })
      })
      passphraseInput.value = ''
      render(opened)
    } catch (error) {
      status.textContent = ''
      showError(error instanceof ShareOpenError ? errorText(error.message) : text('開けませんでした'))
      if (error?.code === 'gone') form.hidden = true
    } finally {
      passphraseInput.readOnly = false
      button.disabled = form.hidden
    }
  })
  if (hasKey) void loadMeta()
  else {
    form.hidden = true
    status.textContent = text('この画面を読み直すと鍵が消えます。受け取った元のリンクをもう一度開いてください。')
  }

  function render(opened) {
    app.querySelector('[role=alert]')?.remove()
    form.hidden = true
    document.querySelector('h1').textContent = opened.title || text('共有された項目')
    status.textContent = opened.remaining > 0 ? text('このリンクはあと {count} 回開けます。', { count: opened.remaining }) : text('このリンクはもう開けません。必要なら今のうちに控えてください。')
    const list = document.getElementById('share-result')
    list.replaceChildren(...opened.items.map(item => {
      const row = document.createElement('div')
      row.className = 'share-item'
      const label = document.createElement('span')
      label.className = 'share-label'
      const name = fieldName(item)
      label.textContent = name
      const value = document.createElement(item.kind === 'notes' ? 'pre' : 'code')
      value.className = 'share-value'
      value.textContent = item.value
      const copy = document.createElement('button')
      copy.type = 'button'
      copy.textContent = text('コピー')
      copy.setAttribute('aria-label', text('{label}をコピー', { label: name }))
      copy.addEventListener('click', () => { void navigator.clipboard.writeText(item.value).then(() => { copy.textContent = text('コピーしました') }, () => { copy.textContent = text('コピーできませんでした。値を選んで写してください') }) })
      row.append(label, value, copy)
      return row
    }))
    list.hidden = false
  }
}

if (typeof document !== 'undefined') startPage()
