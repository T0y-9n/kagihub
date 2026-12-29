import assert from 'node:assert/strict'
import { mkdir, readdir, writeFile } from 'node:fs/promises'
import { join } from 'node:path'
import test from 'node:test'
import { createServer } from 'vite'
import { attach, closeTarget, evaluate, freePort, launchChromium, openTarget, retry, targets } from '../extension/e2e/harness.mjs'

// The desktop app opens at 1180 x 820 (src-tauri/tauri.conf.json), and people resize it. At each of these
// sizes every part of the unlocked screen must sit inside the window: the lock and security buttons at the
// top right, the detail pane on the right, and every button of the bottom bar. 830 is just above the width
// where the phone layout takes over. The generated entry has a long note so the detail pane scrolls.
const SIZES = [[1366, 768], [1180, 820], [1000, 760], [830, 700]]

test('詳細のウェブリンクを別のタブで開く', { timeout: 60_000 }, async () => {
  const port = await freePort()
  const origin = `http://127.0.0.1:${port}`
  const sitePage = `${origin}/robots.txt?detail-link`
  const server = await createServer({ logLevel: 'error', server: { host: '127.0.0.1', port, strictPort: true } })
  const clients = []
  let browser
  try {
    await server.listen()
    browser = await launchChromium({ profilePrefix: 'kv-detail-url-', clients, headless: true, withExtension: false })
    const page = await attach(await openTarget(browser.debugPort, `${origin}/robots.txt`), clients)
    const run = expression => evaluate(page, expression)
    const wait = (expression, message) => retry(() => run(expression), message, 30000)
    await wait("location.pathname === '/robots.txt' && document.readyState === 'complete'", '試験ページの起動')
    await run(`void (${prepare.toString()})(${JSON.stringify(sitePage)}).catch(() => { window.setupFailure = true })`)
    await wait("window.setupFailure || window.flow?.doc()?.querySelector('.unlock-card [type=submit]')?.disabled === false", '試験金庫の準備')
    assert.equal(await run('!window.setupFailure'), true)
    await run('flow.unlock()')
    await wait("[...flow.doc().querySelectorAll('.tree-select')].some(node => node.textContent.trim() === '窓の試験')", '金庫を開く')
    await run("[...flow.doc().querySelectorAll('.tree-select')].find(node => node.textContent.trim() === '窓の試験').click()")
    const link = "flow.doc().querySelector('.detail-pane a.url-link')"
    await wait(`!!${link}`, '詳細のリンクが表示される')
    const screenshotDir = process.env.KV_DETAIL_URL_SCREENSHOTS
    if (screenshotDir) {
      await mkdir(screenshotDir, { recursive: true })
      for (const [width, height] of SIZES) {
        await page.send('Emulation.setDeviceMetricsOverride', { width, height, deviceScaleFactor: 1, mobile: false })
        await wait(`flow.doc().defaultView.innerWidth === ${width}`, `${width} 幅の詳細画面`)
        const { data } = await page.send('Page.captureScreenshot', { format: 'png' })
        await writeFile(join(screenshotDir, `detail-site-link-${width}.png`), Buffer.from(data, 'base64'))
      }
    }
    const center = await run(`(() => {
      const rect = ${link}.getBoundingClientRect()
      const frame = document.querySelector('iframe').getBoundingClientRect()
      return { x: frame.x + rect.x + rect.width / 2, y: frame.y + rect.y + rect.height / 2 }
    })()`)
    await page.send('Input.dispatchMouseEvent', { type: 'mousePressed', ...center, button: 'left', clickCount: 1 })
    await page.send('Input.dispatchMouseEvent', { type: 'mouseReleased', ...center, button: 'left', clickCount: 1 })
    const siteTab = await retry(async () => (await targets(browser.debugPort)).find(target => target.url === sitePage),
      '詳細のリンクが別のタブで開く', 5000)
    await closeTarget(browser.debugPort, siteTab.id)
  } finally {
    for (const client of clients) client.close()
    try { await browser?.shutdown() } finally { await server.close() }
  }
})

async function checkDialogFieldLayout(page, run, wait) {
  const screenshots = process.env.KV_DIALOG_FIELD_SCREENSHOTS
  if (screenshots) await mkdir(screenshots, { recursive: true })
  const capture = async (name, width, selector) => {
    if (!screenshots) return
    await wait(`flow.doc().defaultView.getComputedStyle(flow.doc().querySelector(${JSON.stringify(selector)})).opacity === '1'`, '撮影前に窓の表示が落ち着く')
    const { data } = await page.send('Page.captureScreenshot', { format: 'png' })
    await writeFile(join(screenshots, `${name}-${width}.png`), Buffer.from(data, 'base64'))
  }
  const sizes = [...SIZES, [390, 844]]
  const resize = async (width, height) => {
    await page.send('Emulation.setDeviceMetricsOverride', { width, height, deviceScaleFactor: 1, mobile: false })
    await wait(`flow.doc().defaultView.innerWidth === ${width}`, `${width} 幅へ切り替える`)
  }
  await run("flow.doc().querySelector('.detail-edit').click()")
  await wait("!!flow.doc().querySelector('.entry-editor-advanced summary')", '詳しい設定')
  await run("flow.doc().querySelector('.entry-editor-advanced summary').click()")
  for (const [width, height] of sizes) {
    await resize(width, height)
    const layout = await run(`(() => {
      const doc = flow.doc()
      const kind = doc.querySelector('.entry-editor-advanced select')
      const loginMethod = [...doc.querySelectorAll('.entry-editor-advanced label')].find(label => label.firstChild?.textContent.trim() === 'ログインの方法')?.control
      const editor = doc.querySelector('.entry-editor-body')
      kind.scrollIntoView({ block: 'center' })
      const box = kind.getBoundingClientRect()
      const title = doc.createRange()
      title.selectNodeContents(kind.labels[0].firstChild)
      const name = doc.querySelector('.entry-dialog input[required]').getBoundingClientRect()
      return { height: box.height, nameHeight: name.height, labelBottom: title.getBoundingClientRect().bottom,
        top: box.top, right: box.right, width: box.width, loginWidth: loginMethod?.getBoundingClientRect().width ?? 0,
        scroll: editor.scrollWidth, client: editor.clientWidth }
    })()`)
    assert.ok(layout.height >= 40 && Math.abs(layout.height - layout.nameHeight) <= 2 &&
      layout.top >= layout.labelBottom && layout.right <= width &&
      Math.abs(layout.width - layout.loginWidth) <= 1 && layout.scroll <= layout.client, `${width} 幅の項目の種類 ${JSON.stringify(layout)}`)
    await capture('entry-kind', width, '.entry-dialog')
  }
  await resize(1180, 820)
  await run("flow.doc().querySelector('.entry-dialog .modal-actions button[type=button]').click()")
  await wait("!flow.doc().querySelector('.entry-dialog')", '編集を閉じる')
  await run("flow.doc().querySelector('.detail-action-menu summary').click()")
  await run("[...flow.doc().querySelectorAll('.detail-action-menu button')].find(node => node.textContent.trim() === 'リンクで渡す').click()")
  await wait("!!flow.doc().querySelector('.share-link-form')", '共有リンクの窓')
  for (const [width, height] of sizes) {
    await resize(width, height)
    const layout = await run(`(() => {
      const doc = flow.doc()
      const dialog = doc.querySelector('.share-link-dialog')
      const fields = [...dialog.querySelectorAll('.share-link-options select, .share-link-options input')]
      const boxes = [...dialog.querySelectorAll('.share-link-form input[type=checkbox]')]
      return { heights: fields.map(field => field.getBoundingClientRect().height),
        checkWidth: parseFloat(doc.defaultView.getComputedStyle(doc.documentElement).fontSize) * 1.125, checks: boxes.map(box => box.getBoundingClientRect().width), scroll: dialog.scrollWidth, client: dialog.clientWidth }
    })()`)
    assert.ok(layout.heights.length === 3 && layout.heights.every(height => height >= 40) &&
      layout.checks.length > 0 && layout.checks.every(check => Math.abs(check - layout.checkWidth) <= 0.5) &&
      layout.scroll <= layout.client, `${width} 幅の共有リンクの欄 ${JSON.stringify(layout)}`)
    await capture('share-link-fields', width, '.share-link-dialog')
  }
  await resize(1180, 820)
  await run("flow.doc().querySelector('.share-link-dialog button[aria-label=閉じる]').click()")
  await wait("!flow.doc().querySelector('.share-link-dialog')", '共有リンクの窓を閉じる')
}

async function prepare(siteUrl = 'https://fixture.test/login') {
  const core = await import('/src/core/index.ts')
  const storage = await import('/src/storage/vaultPersistence.ts')
  const { draftToEntry } = await import('/src/features/vault/entryDraft.ts')
  const passphrase = crypto.randomUUID()
  const key = await core.generateKeyFile()
  const initial = await storage.createLocalVault(passphrase, key)
  const login = draftToEntry({ kind: 'login', title: '窓の試験', url: siteUrl, username: 'window-user',
    password: '123456', parentId: null, space: 'shared', tags: '', description: '覚え書きの行\n'.repeat(60), environment: 'other', ownerLabel: '', favorite: false })
  const folder = draftToEntry({ ...login, id: undefined, kind: 'group', title: '保守の資料', tags: '', description: '' })
  const nestedNote = draftToEntry({ ...login, id: undefined, kind: 'note', title: '配布の手順', parentId: folder.id, tags: '', description: '', favorite: true, environment: 'lan' })
  await storage.saveLocalVault([login, folder, nestedNote], initial)
  document.body.style.margin = '0'
  const frame = document.createElement('iframe')
  frame.src = '/'
  frame.style.cssText = 'display:block;border:0;width:100%;height:100vh'
  document.body.replaceChildren(frame)
  const doc = () => frame.contentDocument
  const fill = (node, value) => {
    Object.getOwnPropertyDescriptor(frame.contentWindow.HTMLInputElement.prototype, 'value').set.call(node, value)
    node.dispatchEvent(new Event('input', { bubbles: true }))
  }
  window.flow = {
    doc,
    fillEntryName: value => fill(doc().querySelector('form.entry-dialog input[required]'), value),
    fillUnlock() {
      const form = doc().querySelector('.unlock-card')
      fill(form.querySelector('[type=password]'), passphrase)
      const data = new DataTransfer()
      data.items.add(new File([JSON.stringify(key)], 'test.kvkey', { type: 'application/json' }))
      const file = form.querySelector('[type=file]')
      file.files = data.files
      file.dispatchEvent(new Event('change', { bubbles: true }))
    },
    unlock() {
      this.fillUnlock()
      doc().querySelector('.unlock-card').requestSubmit()
    },
    // Labels of the top bar buttons whose text breaks onto more than one line (a squeezed Lock button, one
    // character per line).
    brokenLabels() {
      // Only the text is measured: the icon beside it sits at a different height and is not a second line.
      return [...doc().querySelectorAll('.topbar button')].filter(node => {
        const walker = doc().createTreeWalker(node, NodeFilter.SHOW_TEXT)
        const lines = new Set()
        for (let text = walker.nextNode(); text; text = walker.nextNode()) {
          if (!text.textContent.trim()) continue
          const range = doc().createRange()
          range.selectNodeContents(text)
          for (const rect of range.getClientRects()) if (rect.width > 0) lines.add(Math.round(rect.top))
        }
        return lines.size > 1
      }).map(node => node.textContent.trim())
    },
    quickActionsLayout() {
      const footer = doc().querySelector('.quick-actions')
      const groups = [...footer.querySelectorAll('[aria-haspopup="menu"]')]
      const shortcut = [...footer.querySelectorAll(':scope > button')].find(node => node.textContent.includes('キーボードの近道'))
      const controls = [...groups, shortcut]
      const boxes = controls.map(control => control?.getBoundingClientRect())
      return {
        labels: groups.map(node => node.textContent.trim()),
        count: controls.length,
        rows: new Set(boxes.map(box => Math.round(box.top))).size,
        right: Math.max(...boxes.map(box => box.right)),
        overflow: footer.scrollWidth > footer.clientWidth,
      }
    },
    clickQuickAction(label, pointerDown = false) {
      const target = [...doc().querySelectorAll('.quick-actions button')].find(node => node.textContent.trim() === label)
      if (!target) return false
      if (pointerDown) target.dispatchEvent(new PointerEvent('pointerdown', { bubbles: true }))
      target.click()
      return true
    },
    openMenuState() {
      const menus = [...doc().querySelectorAll('[role="menu"]')]
      const menu = menus[0]
      const box = menu?.getBoundingClientRect()
      const trigger = menu && doc().querySelector(`[aria-controls="${menu.id}"]`)
      return {
        count: menus.length,
        label: menu?.getAttribute('aria-label') ?? null,
        firstItem: menu?.querySelector('[role="menuitem"]')?.textContent.trim() ?? null,
        focused: doc().activeElement?.textContent.trim() ?? null,
        itemCount: menu?.querySelectorAll('[role="menuitem"]').length ?? 0,
        buttonCount: menu?.querySelectorAll('button').length ?? 0,
        top: box?.top ?? -1,
        right: box?.right ?? -1,
        bottom: box?.bottom ?? -1,
        triggerTop: trigger?.getBoundingClientRect().top ?? -1,
      }
    },
    // Names of the parts whose box reaches outside the window.
    outside() {
      const width = frame.contentWindow.innerWidth, height = frame.contentWindow.innerHeight
      const parts = [
        ...[...doc().querySelectorAll('.topbar button')].map(node => [node.getAttribute('aria-label') || node.textContent.trim(), node]),
        ['詳細の欄', doc().querySelector('.detail-pane')],
        ...[...doc().querySelectorAll('.detail-edit, .detail-action-menu summary, .detail-action-menu[open] button')].map(node => [node.textContent.trim(), node]),
        ...[...doc().querySelectorAll('.quick-actions button')].map(node => [node.textContent.trim(), node]),
      ]
      return parts.filter(([, node]) => {
        const box = node?.getBoundingClientRect()
        return !box || box.width === 0 || box.left < 0 || box.right > width + 0.5 || box.bottom > height + 0.5
      }).map(([name]) => name)
    },
  }
}

test('デスクトップの窓の既定（1180x820）とその前後の幅で、ロック・詳細・下の帯のボタンがどれも窓の中に在り、上の帯の字が折れない', { timeout: 120_000 }, async () => {
  const port = await freePort()
  const server = await createServer({ logLevel: 'error', server: { host: '127.0.0.1', port, strictPort: true } })
  const clients = []
  let browser
  try {
    await server.listen()
    browser = await launchChromium({ profilePrefix: 'kv-app-shell-', clients, headless: true, withExtension: false })
    const page = await attach(await openTarget(browser.debugPort, `http://127.0.0.1:${port}/robots.txt`), clients)
    const run = expression => evaluate(page, expression)
    const wait = (expression, reason, timeout) => retry(() => run(expression), reason, timeout)
    await wait("location.pathname === '/robots.txt' && document.readyState === 'complete'", '試験ページ')
    const checkPasswordToggle = async (form, name) => {
      const button = `${form}.querySelector(${JSON.stringify('button[aria-label="' + name + 'を表示"]')})`
      const input = `${form}.querySelector(${JSON.stringify('input[aria-label="' + name + '"]')})`
      const hide = `${form}.querySelector(${JSON.stringify('button[aria-label="' + name + 'を隠す"]')})`
      assert.equal(await run(`${button}?.type === 'button' && ${input}?.type === 'password'`), true, `${name}は最初に隠れている`)
      await run(`${button}.click()`)
      await wait(`${input}.type === 'text' && !!${hide}`, `${name}を表示する`)
      assert.deepEqual(await run(`['spellcheck', 'autocorrect', 'autocapitalize'].map(name => ${input}.getAttribute(name))`),
        ['false', 'off', 'off'], `${name}を表示中も文章用の補助を使わない`)
      await run(`${hide}.click()`)
      await wait(`${input}.type === 'password' && !!${button}`, `${name}を隠す`)

    }
    await run(`(() => {
      document.body.style.margin = '0'
      const frame = document.createElement('iframe')
      frame.id = 'setup-check'
      frame.src = '/'
      frame.style.cssText = 'display:block;border:0;width:100%;height:100vh'
      document.body.replaceChildren(frame)
    })()`)
    const setupForm = "document.querySelector('#setup-check').contentDocument.querySelector('.setup-card')"
    await wait(`!!${setupForm}`, '初回作成の画面')
    assert.equal(await run(`${setupForm}.querySelectorAll('.setup-entry-choices button').length`), 3)
    assert.equal(await run(`!!${setupForm}.querySelector('input[type=password]')`), false)
    assert.deepEqual(await run(`[...${setupForm}.querySelectorAll('.setup-choice')].map(node => node.getBoundingClientRect().left)`).then(lefts => new Set(lefts).size), 1)
    assert.equal(await run(`${setupForm}.querySelectorAll('.setup-choice-description').length`), 3)
    const setupTitle = `${setupForm}.querySelector('h1').textContent`
    const clickSetupButton = async label => {
      assert.equal(await run(`(() => {
        const button = [...${setupForm}.querySelectorAll('button')].find(node => (node.querySelector('strong')?.textContent ?? node.textContent).trim() === ${JSON.stringify(label)})
        button?.click()
        return !!button
      })()`), true, label)
    }
    await clickSetupButton('会社の金庫に入る')
    await wait(`${setupTitle} === '会社の金庫に入る'`, '会社の金庫の入口')
    await clickSetupButton('スタッフとして初めて登録')
    await wait(`${setupTitle} === '自分の二重鍵で始める'`, 'スタッフ招待の画面')
    await clickSetupButton('戻る')
    await wait(`${setupTitle} === '会社の金庫に入る'`, 'スタッフ招待から会社の金庫へ戻る')
    await clickSetupButton('信頼済み端末の接続用JSON・QRで接続')
    await wait(`${setupTitle} === 'この端末を接続'`, '信頼済み端末の接続画面')
    await clickSetupButton('戻る')
    await wait(`${setupTitle} === '会社の金庫に入る'`, '端末の接続から会社の金庫へ戻る')
    await clickSetupButton('戻る')
    await wait(`${setupTitle} === '鍵ハブを使い始める'`, '会社の金庫から初回画面へ戻る')
    await clickSetupButton('バックアップから戻す')
    await wait(`${setupTitle} === 'バックアップから戻す'`, 'バックアップの復元画面')
    assert.match(await run(`${setupForm}.querySelector('input[type=file]').accept`), /\.kvault/)
    await clickSetupButton('戻る')
    await wait(`${setupTitle} === '鍵ハブを使い始める'`, '復元から初回画面へ戻る')
    await clickSetupButton('新しく金庫を作る')
    await wait(`!!${setupForm}.querySelector('input[type=password]')`, '新しい金庫を作る手順')
    await run(`${setupForm}.querySelector('.setup-choice-back').click()`)
    await wait(`${setupTitle} === '鍵ハブを使い始める'`, '作成画面の上から初回の選択へ戻る')
    await clickSetupButton('新しく金庫を作る')
    await wait(`${setupForm}.querySelectorAll('.setup-stage-waiting').length === 2`, '未着手の確認と作成の手順を区別する')
    await checkPasswordToggle(setupForm, '金庫パスフレーズ')
    await checkPasswordToggle(setupForm, '確認用の金庫パスフレーズ')
    await run(`(() => {
      const form = ${setupForm}
      const view = form.ownerDocument.defaultView
      const set = Object.getOwnPropertyDescriptor(view.HTMLInputElement.prototype, 'value').set
      const input = form.querySelector('[autocomplete=new-password]')
      set.call(input, 'short')
      input.dispatchEvent(new view.Event('input', { bubbles: true }))
    })()`)
    await wait(`${setupForm}.textContent.includes('あと7文字')`, '金庫パスフレーズの残り文字数')
    assert.equal(await run(`${setupForm}.querySelector('[type=submit]').disabled`), true)
    await run(`(() => {
      const form = ${setupForm}
      const view = form.ownerDocument.defaultView
      const set = Object.getOwnPropertyDescriptor(view.HTMLInputElement.prototype, 'value').set
      const passphrase = crypto.randomUUID()
      for (const input of form.querySelectorAll('[autocomplete=new-password]')) {
        set.call(input, passphrase)
        input.dispatchEvent(new view.Event('input', { bubbles: true }))
      }
      form.querySelector('canvas').dispatchEvent(new view.KeyboardEvent('keydown', { key: 'Enter', bubbles: true }))
    })()`)
    await wait(`!${setupForm}.querySelector('.setup-key-button').disabled`, 'キーボードでファイルを作れる状態にする')
    const downloads = join(browser.profileDirectory, 'setup-downloads')
    await mkdir(downloads)
    await page.send('Page.setDownloadBehavior', { behavior: 'allow', downloadPath: downloads })
    await run(`${setupForm}.querySelector('.setup-key-button').click()`)
    await wait(`!!${setupForm}.querySelector('.setup-verify input')`, '作ったファイルを再読込する段へ進む')
    assert.equal(await run(`${setupForm}.querySelector('#setup-create-reason').textContent`), 'key ファイルの確認がまだです。')
    assert.equal(await run(`!${setupForm}.querySelector('canvas')`), true)
    assert.equal(await run(`${setupForm}.querySelector('.setup-recovery-print').textContent.trim()`), '紛失に備えて回復シートを印刷')
    const downloaded = await retry(async () => (await readdir(downloads)).find(name => name.endsWith('.kvkey')), '実際に保存された key ファイル')
    const upload = await page.send('Runtime.evaluate', { expression: `${setupForm}.querySelector('.setup-verify input')` })
    await page.send('DOM.setFileInputFiles', { objectId: upload.result.objectId, files: [join(downloads, downloaded)] })
    await wait(`!${setupForm}.querySelector('[type=submit]').disabled`, '保存した本物のファイルを確認して作成を有効にする')
    assert.equal(await run(`!!(${setupForm}.querySelector('.setup-recovery-print').compareDocumentPosition(${setupForm}.querySelector('.setup-verify')) & Node.DOCUMENT_POSITION_FOLLOWING)`), true)
    const setupDoc = "document.querySelector('#setup-check').contentDocument"
    await run(`${setupForm}.querySelector('[type=submit]').click()`)
    await wait(`!!${setupDoc}.querySelector('.topbar')`, '実際に金庫を作成して開く', 30_000)
    await run("document.querySelector('#setup-check').contentWindow.location.reload()")
    await wait(`!!${setupDoc}.querySelector('.unlock-card')`, '作成した金庫が再読込後に施錠画面を開く')
    await run("document.querySelector('#setup-check').remove()")
    await run(`void (${prepare.toString()})().catch(error => { window.setupFailure = error.name })`)
    await wait("window.setupFailure || window.flow?.doc()?.querySelector('.unlock-card [type=submit]')?.disabled === false", '試験金庫の準備', 60_000)
    assert.equal(await run('!window.setupFailure'), true)
    await checkPasswordToggle("flow.doc().querySelector('.unlock-card')", '金庫パスフレーズ')
    const readabilityShots = process.env.KV_READABILITY_SCREENSHOTS
    if (readabilityShots) await mkdir(readabilityShots, { recursive: true })
    const checkReadableText = async selector => {
      const result = await run(`(() => {
        const doc = flow.doc()
        const node = doc.querySelector(${JSON.stringify(selector)})
        const style = doc.defaultView.getComputedStyle(node)
        const canvas = doc.createElement('canvas')
        canvas.width = canvas.height = 1
        const pixel = canvas.getContext('2d', { willReadFrequently: true })
        const colorParts = color => {
          pixel.clearRect(0, 0, 1, 1)
          pixel.fillStyle = color
          pixel.fillRect(0, 0, 1, 1)
          return [...pixel.getImageData(0, 0, 1, 1).data]
        }
        const luminance = color => color.slice(0, 3).map(value => {
          const srgb = value / 255
          return srgb <= 0.04045 ? srgb / 12.92 : ((srgb + 0.055) / 1.055) ** 2.4
        }).reduce((sum, value, index) => sum + value * [0.2126, 0.7152, 0.0722][index], 0)
        let background
        for (let parent = node; parent; parent = parent.parentElement) {
          const candidate = colorParts(doc.defaultView.getComputedStyle(parent).backgroundColor)
          if (candidate[3] === 255) {
            background = candidate
            break
          }
        }
        const colors = [luminance(colorParts(style.color)), luminance(background ?? [255, 255, 255])]
        return { pixels: parseFloat(style.fontSize), ratio: (Math.max(...colors) + 0.05) / (Math.min(...colors) + 0.05) }
      })()`)
      assert.ok(result.pixels >= 12, `${selector}の文字は12px以上: ${result.pixels}`)
      assert.ok(result.ratio >= 4.5, `${selector}の文字はコントラスト比4.5以上: ${result.ratio}`)
    }
    const checkDetailTextSizes = async () => {
      const smallDetailText = await run(`(() => {
        const doc = flow.doc()
        const detail = doc.querySelector('.detail-pane')
        const text = doc.createTreeWalker(detail, NodeFilter.SHOW_TEXT)
        const range = doc.createRange()
        const found = []
        for (let node = text.nextNode(); node; node = text.nextNode()) {
          if (!node.textContent.trim() || node.parentElement.closest('svg')) continue
          range.selectNodeContents(node)
          if (range.getClientRects().length === 0) continue
          const pixels = parseFloat(doc.defaultView.getComputedStyle(node.parentElement).fontSize)
          if (pixels < 12) found.push({ tag: node.parentElement.tagName, className: node.parentElement.className, pixels })
        }
        return found
      })()`)
      assert.deepEqual(smallDetailText, [], `詳細で12px未満の文字が${smallDetailText.length}箇所`)
    }
    const readabilityShot = async (name, width, height) => {
      if (!readabilityShots) return
      const { data } = await page.send('Page.captureScreenshot', { format: 'png' })
      await writeFile(join(readabilityShots, `${name}-${width}x${height}.png`), Buffer.from(data, 'base64'))
    }
    const readabilityWidth = async (width, height) => {
      await page.send('Emulation.setDeviceMetricsOverride', { width, height, deviceScaleFactor: 1, mobile: false })
      await wait(`flow.doc().defaultView.innerWidth === ${width}`, '読みやすさを確認する幅に変える')
    }
    const startingReadabilityWidth = await run('flow.doc().defaultView.innerWidth')
    const startingReadabilityHeight = await run('flow.doc().defaultView.innerHeight')
    await checkReadableText('.unlock-card .local-note')
    await checkReadableText('.unlock-card .keyfile-drop small')
    if (readabilityShots) {
      for (const [width, height] of SIZES) {
        await readabilityWidth(width, height)
        await readabilityShot('unlock', width, height)
      }
      await readabilityWidth(startingReadabilityWidth, startingReadabilityHeight)
    }
    const printRecovery = "[...flow.doc().querySelectorAll('.recovery-tools button')].find(button => button.textContent.trim() === '回復シートを印刷')"
    assert.equal(await run(`${printRecovery}.disabled`), true, 'ファイルがないときは印刷できない')
    assert.equal(await run(`flow.doc().getElementById(${printRecovery}.getAttribute('aria-describedby')).textContent`), 'key ファイルを選ぶと印刷できます。')
    await checkReadableText('.recovery-print-hint')
    const recoveryShots = process.env.KV_RECOVERY_PRINT_SCREENSHOTS
    const captureRecoveryPrint = async (selected) => {
      if (recoveryShots) await mkdir(recoveryShots, { recursive: true })
      for (const [width, height] of SIZES) {
        await readabilityWidth(width, height)
        const placement = await run(`(() => {
          const doc = flow.doc()
          const button = ${printRecovery}
          const hint = doc.querySelector('.recovery-print-hint')
          if (!hint) return { disabled: button.disabled, hint: false }
          const hintBox = hint.getBoundingClientRect()
          const buttonBox = button.getBoundingClientRect()
          const manual = doc.querySelector('.recovery-typed').getBoundingClientRect()
          return { disabled: button.disabled, hint: true, left: Math.abs(hintBox.left - buttonBox.left),
            gap: hintBox.top - buttonBox.bottom, below: manual.top - hintBox.bottom }
        })()`)
        assert.equal(placement.disabled, !selected)
        assert.equal(placement.hint, !selected)
        if (!selected) assert.ok(placement.left <= 1 && placement.gap >= 0 && placement.gap <= 8 && placement.below >= 8)
        if (recoveryShots) {
          const { data } = await page.send('Page.captureScreenshot', { format: 'png' })
          const name = selected ? 'recovery-print-selected' : 'recovery-print-hint'
          await writeFile(join(recoveryShots, `${name}-${width}.png`), Buffer.from(data, 'base64'))
        }
      }
      await readabilityWidth(startingReadabilityWidth, startingReadabilityHeight)
    }
    await captureRecoveryPrint(false)
    await run('flow.fillUnlock()')
    await wait(`!${printRecovery}.disabled && !flow.doc().querySelector('.recovery-print-hint')`, '鍵ファイルを選ぶと印刷でき、補足が消える')
    await captureRecoveryPrint(true)
    await run("flow.doc().querySelector('.unlock-card [type=submit]').click()")
    await wait("[...flow.doc().querySelectorAll('.tree-select')].some(node => node.textContent.trim() === '窓の試験')", '解錠')
    const listHeading = "flow.doc().querySelector('.list-pane h2')?.textContent"
    const listedEntries = "[...flow.doc().querySelectorAll('.entry-list .entry-name')].map(node => node.textContent)"
    await wait(`${listHeading} === 'すべての項目'`, '解錠した金庫で全項目を開く')
    assert.deepEqual((await run(listedEntries)).sort(), ['窓の試験', '配布の手順'].sort())
    assert.equal(await run("[...flow.doc().querySelectorAll('.entry-card')].find(row => row.querySelector('.entry-name').textContent === '配布の手順').querySelector('.entry-folder').textContent"), '保守の資料')
    assert.equal(await run("[...flow.doc().querySelectorAll('.entry-card')].find(row => row.querySelector('.entry-name').textContent === '窓の試験').querySelector('.entry-folder').textContent"), 'フォルダーなし')
    assert.equal(await run("!!flow.doc().querySelector('.entry-folder svg')"), true)
    const environmentBadges = await run(`Object.fromEntries([...flow.doc().querySelectorAll('.entry-card')].map(row => [
      row.querySelector('.entry-name').textContent, row.querySelector('.entry-tag')?.textContent ?? null,
    ]))`)
    assert.deepEqual(environmentBadges, { '窓の試験': null, '配布の手順': 'LAN' })

    const listBadgeShots = process.env.KV_LIST_BADGE_SCREENSHOTS
    if (listBadgeShots) {
      await mkdir(listBadgeShots, { recursive: true })
      const startingWidth = await run('flow.doc().defaultView.innerWidth')
      const startingHeight = await run('flow.doc().defaultView.innerHeight')
      for (const [width, height] of SIZES) {
        await page.send('Emulation.setDeviceMetricsOverride', { width, height, deviceScaleFactor: 1, mobile: false })
        await wait(`flow.doc().defaultView.innerWidth === ${width}`, '一覧の写真の幅に変える')
        const { data } = await page.send('Page.captureScreenshot', { format: 'png' })
        await writeFile(join(listBadgeShots, `list-badges-${width}x${height}.png`), Buffer.from(data, 'base64'))
      }
      await page.send('Emulation.setDeviceMetricsOverride', { width: startingWidth, height: startingHeight, deviceScaleFactor: 1, mobile: false })
      await wait(`flow.doc().defaultView.innerWidth === ${startingWidth}`, '一覧を撮る前の幅に戻す')
    }
    const chooseCollection = name => run(`[...flow.doc().querySelectorAll('.tree-collection button')].find(button => button.querySelector('.tree-collection-label').textContent === ${JSON.stringify(name)}).click()`)
    const collectionCounts = "[...flow.doc().querySelectorAll('.tree-collection-count')].map(node => node.textContent)"
    assert.deepEqual(await run(collectionCounts), ['2', '1'])
    await chooseCollection('お気に入り')
    await wait(`${listHeading} === 'お気に入り'`, 'お気に入りだけを開く')
    assert.deepEqual(await run(listedEntries), ['配布の手順'])
    assert.equal(await run("flow.doc().querySelector('.entry-folder').textContent"), '保守の資料')
    await run("[...flow.doc().querySelectorAll('.tree-select')].find(node => node.textContent.trim() === '保守の資料').click()")
    await wait(`${listHeading} === '保守の資料'`, 'フォルダーの直下に戻る')
    assert.deepEqual(await run(listedEntries), ['配布の手順'])
    await run("flow.doc().querySelector('.space-switch button:last-child').click()")
    await wait(`${listHeading} === 'すべての項目'`, '個人の金庫へ切り替える')
    assert.deepEqual(await run(listedEntries), [])
    assert.deepEqual(await run(collectionCounts), ['0'])
    const emptyVault = "flow.doc().querySelector('.list-pane .empty-personal-vault')"
    assert.equal(await run(`${emptyVault}?.querySelector('p')?.textContent`), '個人の金庫はまだ空です。')
    assert.deepEqual(await run(`[...flow.doc().querySelectorAll('.workspace .empty-state')].map(node => node.textContent.includes('個人の金庫はまだ空です。'))`), [true])
    assert.equal(await run("flow.doc().querySelector('.tree-pane [aria-label=ルートに登録]') || flow.doc().querySelector('.list-pane .pane-heading button')"), null, '登録の入口を中央に一つだけ出す')
    const emptyShots = process.env.KV_EMPTY_VAULT_SCREENSHOTS
    await readabilityWidth(390, 844)
    const sortGap = await run(`(() => {
      const heading = flow.doc().querySelector('.list-pane .pane-heading h2')
      const sorting = flow.doc().querySelector('.list-pane .entry-list-actions')
      return sorting.getBoundingClientRect().top - heading.getBoundingClientRect().bottom
    })()`)
    assert.ok(sortGap >= 0 && sortGap <= 16, `見出し直下の並べ替えとの間隔: ${sortGap}`)
    if (emptyShots) {
      await mkdir(emptyShots, { recursive: true })
      const { data } = await page.send('Page.captureScreenshot', { format: 'png' })
      await writeFile(join(emptyShots, 'empty-personal-vault-390.png'), Buffer.from(data, 'base64'))
    }
    await readabilityWidth(startingReadabilityWidth, startingReadabilityHeight)
    await run(`${emptyVault}.querySelector('button.primary').click()`)
    await wait("!!flow.doc().querySelector('.entry-dialog')", '最初の項目の登録を開く')
    await run("flow.doc().querySelector('.entry-dialog .modal-actions button[type=button]').click()")
    await wait("!flow.doc().querySelector('.entry-dialog')", '登録を閉じる')
    await run(`${emptyVault}.querySelector('button.secondary').click()`)
    await wait("!!flow.doc().querySelector('.import-dialog')", '中央の入口から取り込みを開く')
    await run("flow.doc().querySelector('.import-dialog .modal-header button').click()")
    await wait("!flow.doc().querySelector('.import-dialog')", '取り込みを閉じる')
    await run("flow.doc().querySelector('.space-switch button:first-child').click()")
    await wait(`${listHeading} === 'すべての項目' && (${listedEntries}).length === 2`, '共有の金庫の全項目へ戻る')
    assert.equal(await run(`!!${emptyVault}`), false, '共有の金庫で個人の空の案内を出さない')
    await wait("flow.doc().querySelector('.sync-chip')?.getAttribute('aria-label') === '同期: 未設定'", '同期未設定の表示')
    await run("flow.doc().querySelector('.sync-chip').click()")
    const syncDialog = "flow.doc().querySelector('.sync-dialog')"
    await wait(`!!${syncDialog}`, '同期の設定画面')
    assert.equal(await run(`${syncDialog}.textContent.includes('今すぐ同期')`), false)
    assert.equal(await run(`${syncDialog}.querySelector('details').open`), false)
    await run(`${syncDialog}.querySelector('details summary').click()`)
    await wait(`${syncDialog}.querySelector('details').open`, '同期設定ファイルの内訳を開ける')
    const createSetupButton = `${syncDialog}.querySelector('.modal-actions .primary')`
    assert.equal(await run(`${createSetupButton}.disabled`), true)
    const missingSyncFields = `${syncDialog}.querySelector('#sync-setup-reason').textContent`
    assert.match(await run(missingSyncFields), /^同期URL.+会社名.+管理者のメールを入れてください。$/)
    assert.equal(await run(`${syncDialog}.querySelector('input[type=email]').required`), true)
    assert.equal(await run(`${syncDialog}.querySelector('input[placeholder="合同会社〇〇"]').value`), '')
    const fillSyncField = (selector, value) => run(`(() => {
      const input = ${syncDialog}.querySelector(${JSON.stringify(selector)})
      const view = input.ownerDocument.defaultView
      Object.getOwnPropertyDescriptor(view.HTMLInputElement.prototype, 'value').set.call(input, ${JSON.stringify(value)})
      input.dispatchEvent(new view.Event('input', { bubbles: true }))
    })()`)
    assert.equal(await run(`${syncDialog}.querySelector('input[type=url]').value`), '', '知らないサーバーを初めから入れておかない')
    await fillSyncField('input[type=url]', 'https://vault.example.test/api')
    await fillSyncField('input[type=email]', 'owner@example.test')
    await wait(`${createSetupButton}.disabled && ${missingSyncFields} === '会社名を入れてください。'`, '会社名も必要と表示する')
    await fillSyncField('input[placeholder="合同会社〇〇"]', '試験会社')
    await wait(`!${createSetupButton}.disabled && !${syncDialog}.querySelector('#sync-setup-reason')`, '必須欄を入力した後に設定ファイルを作成できる')
    await run(`${createSetupButton}.click()`)
    await wait(`!!${syncDialog}.querySelector('.bootstrap-ready')`, '入力したメールで実際に設定ファイルを生成する')
    assert.equal(await run(`${syncDialog}.textContent.includes('今すぐ同期')`), false)
    await run(`${syncDialog}.querySelector('.modal-header button').click()`)
    await wait(`!${syncDialog}`, '同期の設定を閉じる')
    assert.equal(await run("flow.doc().querySelector('.tree-pane h2').textContent"), 'フォルダーと項目')
    assert.deepEqual(await run("[...flow.doc().querySelectorAll('.space-switch button')].map(button => button.textContent)"),
      ['共有の金庫', '個人の金庫'])
    await run("[...flow.doc().querySelectorAll('.tree-select')].find(node => node.textContent.trim() === '窓の試験').click()")
    await wait("!!flow.doc().querySelector('.detail-edit')", '項目の詳細')
    await run("flow.doc().querySelector('.detail-action-menu summary').click()")
    assert.equal(await run("flow.doc().querySelector('.detail-action-menu[open] .detail-destructive-action').textContent.trim()"), '削除')
    assert.equal(await run("flow.doc().querySelector('.detail-action-menu[open] .detail-action-list').lastElementChild.className"), 'detail-destructive-action')
    await run("flow.doc().querySelector('.detail-action-menu summary').dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true }))")
    await wait("!flow.doc().querySelector('.detail-action-menu[open]')", '詳細の操作を閉じる')
    // Give the signing startup a chance to finish reading the local configuration.
    await run('new Promise(resolve => setTimeout(() => resolve(true), 1000))')
    assert.equal(await run("!!flow.doc().querySelector('.signing-error-banner')"), false,
      '同期を使わない金庫には署名連携の警告を出さない')
    const breadcrumbShots = process.env.KV_BREADCRUMB_FOCUS_SCREENSHOTS
    if (breadcrumbShots) await mkdir(breadcrumbShots, { recursive: true })
    const spaceSwitchShots = process.env.KV_SPACE_SWITCH_SCREENSHOTS
    if (spaceSwitchShots) await mkdir(spaceSwitchShots, { recursive: true })
    for (const [width, height] of [[390, 844], [830, 700]]) {
      await page.send('Emulation.setDeviceMetricsOverride', { width, height, deviceScaleFactor: 1, mobile: false })
      await wait(`flow.doc().defaultView.innerWidth === ${width}`, `${width} 幅の金庫切り替え`)
      const labels = await run(`(() => {
        const doc = flow.doc()
        return [...doc.querySelectorAll('.space-switch button')].map(button => {
          const label = button.lastChild
          const range = doc.createRange()
          range.selectNodeContents(label)
          const rects = range.getClientRects()
          const bounds = button.getBoundingClientRect()
          return [label.textContent, rects.length === 1 &&
            rects[0].left >= bounds.left && rects[0].right <= bounds.right]
        })
      })()`)
      assert.deepEqual(labels, [['共有の金庫', true], ['個人の金庫', true]], `${width} 幅で金庫名が一行に収まる`)
      if (spaceSwitchShots) {
        const { data } = await page.send('Page.captureScreenshot', { format: 'png' })
        await writeFile(join(spaceSwitchShots, `space-switch-${width}.png`), Buffer.from(data, 'base64'))
      }
    }
    const found = {}
    for (const [width, height] of SIZES) {
      await page.send('Emulation.setDeviceMetricsOverride', { width, height, deviceScaleFactor: 1, mobile: false })
      await wait(`flow.doc().defaultView.innerWidth === ${width}`, `${width} 幅`)
      assert.equal(await run(`(() => {
        const [shared, personal] = flow.doc().querySelectorAll('.space-switch button')
        return personal.getBoundingClientRect().left - shared.getBoundingClientRect().right
      })()`) >= 8, true, `${width} 幅の金庫切り替えの間隔`)

      await run("flow.doc().querySelector('.detail-action-menu summary').click()")
      assert.deepEqual(await run(`(() => {
        const app = flow.doc(), title = app.querySelector('.detail-title h2')
        return {
          wrapperFits: document.documentElement.scrollWidth === document.documentElement.clientWidth,
          appFits: app.documentElement.scrollWidth === app.documentElement.clientWidth,
          robotsText: document.body.textContent.includes('Disallow:'),
          titleOnOneLine: title.scrollHeight === title.clientHeight,
          shortTitleFits: title.scrollWidth === title.clientWidth,
          fullTitle: title.title,
        }
      })()`), { wrapperFits: true, appFits: true, robotsText: false, titleOnOneLine: true, shortTitleFits: true, fullTitle: '窓の試験' }, `${width} 幅`)
      if (width === 830 || width === 1366) {
        assert.equal(await run(`(() => {
          const app = flow.doc()
          const title = app.querySelector('.detail-title h2').getBoundingClientRect()
          const actions = app.querySelector('.detail-actions').getBoundingClientRect()
          return actions.top >= title.bottom
        })()`), width === 830, `${width} 幅の詳細操作の行`)
      }
      found[`${width}x${height}`] = { outside: await run('flow.outside()'), broken: await run('flow.brokenLabels()') }
      await run("flow.doc().querySelector('.detail-action-menu summary').click()")
      await run("flow.doc().querySelector('.space-switch button:last-child').focus()")
      await page.send('Input.dispatchKeyEvent', { type: 'rawKeyDown', key: 'Tab', code: 'Tab', windowsVirtualKeyCode: 9 })
      await page.send('Input.dispatchKeyEvent', { type: 'keyUp', key: 'Tab', code: 'Tab', windowsVirtualKeyCode: 9 })
      const outline = await run(`(() => {
        const doc = flow.doc()
        const button = doc.querySelector('.breadcrumbs > button')
        const style = doc.defaultView.getComputedStyle(button)
        return {
          focused: doc.activeElement === button && button.matches(':focus-visible'),
          width: parseFloat(style.outlineWidth),
          offset: parseFloat(style.outlineOffset),
        }
      })()`)
      assert.ok(outline.focused && outline.width === 2 && outline.offset <= -outline.width,
        `${width} 幅のパンくずの焦点枠 ${JSON.stringify(outline)}`)
      if (breadcrumbShots) {
        const { data } = await page.send('Page.captureScreenshot', { format: 'png' })
        await writeFile(join(breadcrumbShots, `breadcrumb-focus-${width}.png`), Buffer.from(data, 'base64'))
      }
    }
    const empty = Object.fromEntries(SIZES.map(([width, height]) => [`${width}x${height}`, { outside: [], broken: [] }]))
    assert.deepEqual(found, empty, '幅ごとの、窓の外に出ている物（outside）、上の帯で字が折れているボタン（broken）')

    await page.send('Emulation.setDeviceMetricsOverride', { width: 1180, height: 820, deviceScaleFactor: 1, mobile: false })
    await wait('flow.doc().defaultView.innerWidth === 1180', '1180 幅へ戻す')
    await run("flow.doc().querySelector('.detail-edit').click()")
    await wait("!!flow.doc().querySelector('.entry-dialog input[type=password]')", '編集の窓')
    for (const width of [1180, 760]) {
      await page.send('Emulation.setDeviceMetricsOverride', { width, height: 820, deviceScaleFactor: 1, mobile: false })
      await wait(`flow.doc().defaultView.innerWidth === ${width}`, `${width} 幅で編集`)
      assert.equal(await run(`(() => {
        const dialog = flow.doc().querySelector('.entry-dialog')
        const password = dialog.querySelector('input[type=password]').getBoundingClientRect()
        const submit = dialog.querySelector('button[type=submit]').getBoundingClientRect()
        const advanced = dialog.querySelector('.entry-editor-advanced')
        return !dialog.querySelector('.kind-switch') && advanced?.open === false &&
          password.height > 0 && password.bottom <= submit.top && submit.bottom <= 820 &&
          dialog.querySelector('.entry-editor-body').scrollTop === 0
      })()`), true, '名前とパスワードをすぐ読め、保存操作が最初から窓の中にある')
    }
    const entryEditor = "flow.doc().querySelector('form.entry-dialog')"
    const entryEditorShots = process.env.KV_ENTRY_EDITOR_DETAILS_SCREENSHOTS
    const entryEditorShot = async (name, width, height, selector) => {
      await run(`(async () => {
        const doc = flow.doc()
        const editor = ${entryEditor}
        const animations = editor.getAnimations({ subtree: true }).filter(animation => animation.effect?.getComputedTiming().iterations < Infinity)
        await Promise.allSettled(animations.map(animation => animation.finished))
        editor.querySelector(${JSON.stringify(selector)}).scrollIntoView({ block: 'center', behavior: 'instant' })
        await new Promise(resolve => doc.defaultView.requestAnimationFrame(() => doc.defaultView.requestAnimationFrame(resolve)))
      })()`)
      const { data } = await page.send('Page.captureScreenshot', { format: 'png' })
      await writeFile(join(entryEditorShots, `${name}-${width}x${height}.png`), Buffer.from(data, 'base64'))
    }
    assert.equal(await run(`${entryEditor}.querySelector('input[required]').labels[0].textContent`), '名前（必須）')
    const advanced = `${entryEditor}.querySelector('.entry-editor-advanced')`
    await run(`${advanced}.querySelector('summary').click()`)
    assert.equal(await run(`[...${advanced}.querySelectorAll('select')].some(select => select.labels[0]?.firstChild.textContent.trim() === 'ログインの方法')`), true)
    assert.equal(await run(`(() => {
      const group = ${advanced}.querySelector('.entry-fill-only')
      const input = group.querySelector('input[type=checkbox]')
      const help = group.ownerDocument.getElementById(input.getAttribute('aria-describedby'))
      const checked = input.checked
      help.click()
      if (input.checked !== checked) return false
      input.labels[0].click()
      const labelToggles = input.checked !== checked
      input.labels[0].click()
      return labelToggles && help.getBoundingClientRect().top >= input.labels[0].getBoundingClientRect().bottom
    })()`), true, '入力だけ許す補足はチェック欄の下にあり、補足を押しても状態を変えない')
    if (entryEditorShots) {
      await mkdir(entryEditorShots, { recursive: true })
      for (const [width, height] of SIZES) {
        await page.send('Emulation.setDeviceMetricsOverride', { width, height, deviceScaleFactor: 1, mobile: false })
        await wait(`flow.doc().defaultView.innerWidth === ${width}`, '編集の写真の幅に変える')
        await entryEditorShot('entry-name', width, height, 'input[required]')
        await entryEditorShot('entry-sign-in', width, height, '.entry-editor-advanced select:has(option[value=password])')
        await entryEditorShot('entry-fill-only', width, height, '.entry-fill-only')
      }
    }
    await run(`${advanced}.querySelector('summary').click()`)
    await run(`${entryEditor}.querySelector('.entry-editor-body').scrollTop = 0`)
    await checkPasswordToggle("flow.doc().querySelector('.entry-dialog')", 'パスワード')
    await run("flow.doc().querySelector('.entry-dialog .modal-actions button[type=button]').click()")
    await wait("!flow.doc().querySelector('.entry-dialog')", '編集を閉じる')
    await checkDialogFieldLayout(page, run, wait)
    await page.send('Emulation.setDeviceMetricsOverride', { width: 1180, height: 820, deviceScaleFactor: 1, mobile: false })
    await wait('flow.doc().defaultView.innerWidth === 1180', '1180 幅へ戻す')
    const shareAction = "flow.doc().querySelector('.detail-action-menu button[title=期限と回数つきのリンクで渡す]')"
    await run("flow.doc().querySelector('.detail-action-menu summary').click()")
    await run(`${shareAction}.click()`)
    await wait("!!flow.doc().querySelector('.share-link-dialog')", '項目からリンクで渡す画面を開く')
    const shareDialog = "flow.doc().querySelector('.share-link-dialog')"
    const shareRelayShots = process.env.KV_SHARE_RELAY_ENTRY_SCREENSHOTS
    const shareRelayShot = async (name, container) => {
      if (!shareRelayShots) return
      await mkdir(shareRelayShots, { recursive: true })
      for (const [width, height] of SIZES) {
        await page.send('Emulation.setDeviceMetricsOverride', { width, height, deviceScaleFactor: 1, mobile: false })
        await wait(`flow.doc().defaultView.innerWidth === ${width}`, '共有リンクの写真の幅に変える')
        await run(`(async () => {
          const view = flow.doc().defaultView
          const animations = ${container}.getAnimations({ subtree: true }).filter(animation => animation.effect?.getComputedTiming().iterations < Infinity)
          await Promise.allSettled(animations.map(animation => animation.finished))
          await new Promise(resolve => view.requestAnimationFrame(() => view.requestAnimationFrame(resolve)))
        })()`)
        const { data } = await page.send('Page.captureScreenshot', { format: 'png' })
        await writeFile(join(shareRelayShots, `${name}-${width}x${height}.png`), Buffer.from(data, 'base64'))
      }
      await page.send('Emulation.setDeviceMetricsOverride', { width: 1180, height: 820, deviceScaleFactor: 1, mobile: false })
      await wait('flow.doc().defaultView.innerWidth === 1180', '共有リンクの写真を撮る前の幅に戻す')
    }
    assert.equal(await run(`${shareDialog}.querySelector('button[type=submit]').disabled`), true)
    const openRelaySettings = `[...${shareDialog}.querySelectorAll('button')].find(button => button.textContent === '置き場を設定する')`
    assert.equal(await run(`!!${openRelaySettings}`), true, '置き場が未設定の案内に設定を開く操作がある')
    await shareRelayShot('link-setup-entry', shareDialog)
    await run(`${openRelaySettings}.click()`)
    await wait("!flow.doc().querySelector('.share-link-dialog') && !!flow.doc().querySelector('.security-settings-dialog[open] #settings-section-entries:not([hidden])')", '置き場のある項目の扱いを直接開く')
    assert.equal(await run("flow.doc().activeElement.name"), 'share-relay-url', '置き場のURL欄にフォーカスする')
    await shareRelayShot('link-setup-target', "flow.doc().querySelector('.security-settings-dialog[open]')")
    await run("flow.doc().querySelector('.security-settings-dialog > .modal-actions button').click()")
    await wait("!flow.doc().querySelector('.security-settings-dialog')", '置き場の設定を閉じる')
    await run("flow.doc().querySelector('.topbar button[aria-label=設定]').click()")
    await wait("!!flow.doc().querySelector('.security-settings-dialog[open] #settings-section-unlock:not([hidden])')", '上の帯から通常の設定を開く')
    const safetyScore = "flow.doc().querySelector('button.vault-safety-score')"
    const safetyScoreShots = process.env.KV_SAFETY_SCORE_SCREENSHOTS
    await run("flow.doc().querySelector('[aria-controls=settings-section-audit]').click()")
    assert.match(await run(`${safetyScore}?.textContent ?? ''`), /\d+点・要対応/, '点数と評価を一緒に表示する')
    await run(`${safetyScore}.click()`)
    await wait("!!flow.doc().querySelector('.vault-audit-dialog[open]')", '設定の点数から金庫の点検を開く')
    await run("flow.doc().querySelector('.vault-audit-dialog button[aria-label=点検を閉じる]').click()")
    await wait("!flow.doc().querySelector('.vault-audit-dialog[open]')", '点検を閉じて設定へ戻る')
    await run("flow.doc().querySelector('[aria-controls=settings-section-unlock]').click()")
    assert.equal(await run(`(() => {
      const setting = flow.doc().querySelector('.clipboard-clear-setting')
      const view = setting.ownerDocument.defaultView
      return setting.querySelector('select').getBoundingClientRect().height >= 40 &&
        parseFloat(view.getComputedStyle(setting.querySelector('small')).fontSize) >= 12
    })()`), true, 'クリップボード消去時間を押しやすい欄と読める説明で表示する')
    const settingsFieldShots = process.env.KV_SETTINGS_FIELD_SCREENSHOTS
    if (settingsFieldShots) await mkdir(settingsFieldShots, { recursive: true })
    if (safetyScoreShots) await mkdir(safetyScoreShots, { recursive: true })
    const settingsFieldShot = async (name, width, height, selector, directory = settingsFieldShots) => {
      if (!directory) return
      await page.send('Emulation.setDeviceMetricsOverride', { width, height, deviceScaleFactor: 1, mobile: false })
      await wait(`flow.doc().defaultView.innerWidth === ${width}`, '設定の写真の幅に変える')
      await run(`(async () => {
        const doc = flow.doc()
        const dialog = doc.querySelector('.security-settings-dialog[open]')
        const animations = dialog.getAnimations({ subtree: true }).filter(animation => animation.effect?.getComputedTiming().iterations < Infinity)
        await Promise.allSettled(animations.map(animation => animation.finished))
        doc.querySelector(${JSON.stringify(selector)}).scrollIntoView({block:'center', behavior:'instant'})
        await new Promise(resolve => doc.defaultView.requestAnimationFrame(() => doc.defaultView.requestAnimationFrame(resolve)))
      })()`)
      await wait("flow.doc().defaultView.getComputedStyle(flow.doc().querySelector('.security-settings-dialog')).opacity === '1'", '設定の窓の動きが終わる')
      const { data } = await page.send('Page.captureScreenshot', { format: 'png' })
      await writeFile(join(directory, `${name}-${width}x${height}.png`), Buffer.from(data, 'base64'))
    }
    if (safetyScoreShots) {
      for (const [width, height] of SIZES) {
        await settingsFieldShot('clipboard-clear', width, height, '.clipboard-clear-setting', safetyScoreShots)
      }
      await run("flow.doc().querySelector('[aria-controls=settings-section-audit]').click()")
      for (const [width, height] of SIZES) {
        await settingsFieldShot('safety-score', width, height, '.vault-safety-score', safetyScoreShots)
      }
      await run("flow.doc().querySelector('[aria-controls=settings-section-unlock]').click()")
      await page.send('Emulation.setDeviceMetricsOverride', { width: 1180, height: 820, deviceScaleFactor: 1, mobile: false })
      await wait('flow.doc().defaultView.innerWidth === 1180', '点数の写真を撮る前の幅に戻す')
    }
    assert.equal(await run("flow.doc().querySelector('.security-settings-dialog > .modal-actions button').textContent"), '閉じる')
    assert.equal(await run("!!flow.doc().querySelector('.my-number-card-setting .settings-availability[role=status]')"), true)
    const securityKeyFile = "flow.doc().querySelector('.security-key-register input[type=file]')"
    assert.equal(await run(`${securityKeyFile}.accept`), '.kvkey,application/json')
    assert.equal(await run(`${securityKeyFile}.closest('.keyfile-drop').querySelector('span').textContent`), 'key ファイルを選ぶ')
    for (const [width, height] of SIZES) {
      await settingsFieldShot('security-key', width, height, '.security-key-register')
    }
    const filePicker = await page.send('Runtime.evaluate', { expression: securityKeyFile })
    await page.send('DOM.setFileInputFiles', { objectId: filePicker.result.objectId, files: [join(downloads, downloaded)] })
    await wait(`${securityKeyFile}.closest('.keyfile-drop').querySelector('span').textContent === ${JSON.stringify(downloaded)}`, '実際に選んだ鍵ファイルの名前を表示する')
    await run("flow.doc().querySelector('[aria-controls=settings-section-entries]').click()")
    assert.equal(await run(`!!flow.doc().querySelector('.space-profile-form.form-grid input[maxlength="200"]')`), true)
    const relay = "flow.doc().querySelector('.share-relay-setting')"
    await wait(`!!${relay}.closest('section[id]').matches(':not([hidden])')`, '置き場の設定を開く')
    const enterRelay = value => run(`(() => {
      const input = ${relay}.querySelector('input[type=url]')
      const view = input.ownerDocument.defaultView
      Object.getOwnPropertyDescriptor(view.HTMLInputElement.prototype, 'value').set.call(input, ${JSON.stringify(value)})
      input.dispatchEvent(new view.Event('input', { bubbles: true }))
    })()`)
    await enterRelay('http://relay.example.test')
    await run(`${relay}.querySelector('button').click()`)
    await wait(`!!${relay}.querySelector('[role=alert]') && !${relay}.querySelector('[role=status]')`, '保存できないURLには完了を表示しない')
    await enterRelay('https://relay.example.test')
    await run(`${relay}.querySelector('button').click()`)
    await wait(`${relay}.querySelector('[role=status]')?.textContent === '保存しました'`, '置き場を保存したことを表示する')
    for (const [width, height] of SIZES) {
      await settingsFieldShot('share-relay', width, height, '.share-relay-setting')
    }
    if (settingsFieldShots) {
      await page.send('Emulation.setDeviceMetricsOverride', { width: 1180, height: 820, deviceScaleFactor: 1, mobile: false })
      await wait('flow.doc().defaultView.innerWidth === 1180', '設定の写真を撮る前の幅に戻す')
    }
    await run("flow.doc().querySelector('.security-settings-dialog > .modal-actions button').click()")
    await wait("!flow.doc().querySelector('.security-settings-dialog')", '下の閉じるボタンで設定を閉じる')
    await run(`if (!${shareAction}.closest('details').open) flow.doc().querySelector('.detail-action-menu summary').click()`)
    await run(`${shareAction}.click()`)
    await wait(`!!${shareDialog}`, '設定済みの項目からリンクで渡す画面を開く')
    assert.equal(await run(`!!${openRelaySettings} || ${shareDialog}.querySelector('button[type=submit]').disabled`), false, '設定済みならリンク作成を選べる')
    await run(`${shareDialog}.querySelector('button[aria-label=閉じる]').click()`)
    await wait(`!${shareDialog}`, 'リンクで渡す画面を閉じる')
    await run("flow.doc().querySelector('.topbar button[aria-label=設定]').click()")
    await wait("!!flow.doc().querySelector('.security-settings-dialog[open]')", '設定を開き直す')
    await run("flow.doc().querySelector('[aria-controls=settings-section-entries]').click()")
    assert.equal(await run(`${relay}.querySelector('input').value`), 'https://relay.example.test')
    await enterRelay('')
    await run(`${relay}.querySelector('button').click()`)
    await wait(`${relay}.querySelector('[role=status]')?.textContent === '置き場を外しました'`, '置き場を外したことを表示する')
    await run("flow.doc().querySelector('[aria-controls=settings-section-unlock]').click()")
    assert.equal(await run("!!flow.doc().querySelector('#settings-section-unlock:not([hidden])')"), true)
    assert.equal(await run("flow.doc().querySelector('.settings-section-nav').getBoundingClientRect().width > 0"), true)
    await run("flow.doc().querySelector('[aria-controls=settings-section-display]').click()")
    await wait("!!flow.doc().querySelector('#settings-section-display:not([hidden]) select[aria-label=言語]')", '左の目次から表示へ切り替える')
    await page.send('Emulation.setDeviceMetricsOverride', { width: 760, height: 820, deviceScaleFactor: 1, mobile: false })
    await wait("flow.doc().querySelector('.settings-section-select').getBoundingClientRect().width > 0", '狭い幅の選択欄')
    assert.equal(await run("flow.doc().querySelector('.settings-section-nav').getBoundingClientRect().width"), 0)
    await run(`(() => {
      const select = flow.doc().querySelector('.settings-section-select')
      const view = flow.doc().defaultView
      Object.getOwnPropertyDescriptor(view.HTMLSelectElement.prototype, 'value').set.call(select, 'connections')
      select.dispatchEvent(new view.Event('change', { bubbles: true }))
    })()`)
    await wait("!!flow.doc().querySelector('#settings-section-connections:not([hidden])')", '狭い幅でつなぐ先を選ぶ')
    await run("flow.doc().querySelector('.security-settings-dialog button[aria-label=閉じる]').click()")
    await wait("!flow.doc().querySelector('.security-settings-dialog')", '設定を閉じる')
    await run("flow.doc().querySelector('.topbar button[aria-label=金庫の点検]').click()")
    await wait("!!flow.doc().querySelector('.vault-audit-dialog[open]')", '上の帯から金庫の点検を直接開く')
    assert.equal(await run("!!flow.doc().querySelector('.security-settings-dialog[open]')"), false)
    assert.equal(await run("flow.doc().querySelector('.topbar-audit-count').textContent"), '1')
    assert.equal(await run("flow.doc().querySelector('.vault-audit-count-active').textContent"), '弱いパスワード 1件')
    assert.equal(await run(`(() => {
      const doc = flow.doc()
      const badge = doc.defaultView.getComputedStyle(doc.querySelector('.vault-audit-count-active'))
      const detailWarning = doc.defaultView.getComputedStyle(doc.querySelector('.security-finding.danger'))
      return badge.color === detailWarning.color && badge.borderColor === detailWarning.color
    })()`), true)
    assert.equal(await run("[...flow.doc().querySelectorAll('.vault-audit-overview button')].some(button => button.textContent.endsWith(' 0件'))"), false)
    assert.equal(await run("!!flow.doc().querySelector('.vault-audit-clear-results #unsecured-sites-title')"), true)
    await run("[...flow.doc().querySelectorAll('.vault-audit-overview button')].find(button => button.textContent === '弱いパスワード 1件').click()")
    assert.equal(await run("flow.doc().activeElement.id"), 'password-audit-title')
    await run("flow.doc().querySelector('.password-audit .security-audit-open').click()")
    await wait("!!flow.doc().querySelector('.detail-return-to-audit')", '点検から開いた項目に戻り道を表示する')
    await run("flow.doc().querySelector('.detail-return-to-audit').click()")
    await wait("!!flow.doc().querySelector('.vault-audit-dialog[open]')", '項目の詳細から点検へ戻る')

    await run("flow.doc().querySelector('.vault-audit-dialog button[aria-label=点検を閉じる]').click()")
    await wait("!flow.doc().querySelector('.vault-audit-dialog')", '金庫の点検を閉じる')
    await page.send('Emulation.setDeviceMetricsOverride', { width: 1180, height: 820, deviceScaleFactor: 1, mobile: false })
    await wait('flow.doc().defaultView.innerWidth === 1180', '設定の確認後に1180幅へ戻す')

    const quickActionsLayout = await run('flow.quickActionsLayout()')
    const { right: quickActionsRight, ...quickActionsWithoutRight } = quickActionsLayout
    assert.deepEqual(quickActionsWithoutRight, {
      labels: ['取り込みと書き出し', '整理', '自動入力と鍵', '職員と端末'],
      count: 5,
      rows: 1,
      overflow: false,
    }, '実Appの4つのまとまりとキーボードの近道が一列で窓内に収まる')
    assert.equal(quickActionsRight <= 1180, true, '下段の右端が窓内に収まる')

    const shortcutShots = process.env.KV_SEARCH_HELP_SCREENSHOTS
    if (shortcutShots) await mkdir(shortcutShots, { recursive: true })
    const searchHelp = "flow.doc().querySelector('button[aria-label=検索の絞り込みを開く]')"
    for (const [width, height] of SIZES) {
      await page.send('Emulation.setDeviceMetricsOverride', { width, height, deviceScaleFactor: 1, mobile: false })
      await wait(`flow.doc().defaultView.innerWidth === ${width}`, '検索の説明の窓幅を変える')
      await run(`${searchHelp}.click()`)
      assert.equal(await run("flow.doc().activeElement?.getAttribute('aria-label')"), '閉じる')
      assert.equal(await run(`(() => {
        const doc = flow.doc()
        const panel = doc.querySelector('.search-help-popover')
        const search = doc.querySelector('.global-search').getBoundingClientRect()
        const bounds = panel?.getBoundingClientRect()
        const rows = Array.from(panel?.querySelectorAll('tbody tr') ?? [])
        const code = panel?.querySelector('code')
        const styles = code && doc.defaultView.getComputedStyle(code)
        return !!bounds && bounds.top >= search.bottom && bounds.top - search.bottom < 16 &&
          bounds.left >= 0 && bounds.right <= ${width} && bounds.bottom <= ${height} &&
          !doc.querySelector('.shortcuts-dialog') && rows.length === 3 &&
          rows.every(row => row.cells.length === 2) &&
          styles?.fontSize === doc.defaultView.getComputedStyle(code.parentElement).fontSize &&
          styles.borderTopWidth !== '0px'
      })()`), true, '検索欄の下に、囲んだ入力例と期限の二列の表が見える')
      if (shortcutShots) {
        await run(`(async () => {
          const panel = flow.doc().querySelector('.search-help-popover')
          await Promise.allSettled(panel.getAnimations().map(animation => animation.finished))
          await new Promise(resolve => panel.ownerDocument.defaultView.requestAnimationFrame(resolve))
        })()`)
        const { data } = await page.send('Page.captureScreenshot', { format: 'png' })
        await writeFile(join(shortcutShots, `search-help-${width}x${height}.png`), Buffer.from(data, 'base64'))
      }
      await page.send('Input.dispatchKeyEvent', { type: 'rawKeyDown', key: 'Escape', code: 'Escape', windowsVirtualKeyCode: 27 })
      await page.send('Input.dispatchKeyEvent', { type: 'keyUp', key: 'Escape', code: 'Escape', windowsVirtualKeyCode: 27 })
      await wait(`flow.doc().activeElement === ${searchHelp}`, '閉じると検索の疑問符に戻る')
    }
    await page.send('Emulation.setDeviceMetricsOverride', { width: 1180, height: 820, deviceScaleFactor: 1, mobile: false })
    await run("flow.doc().querySelector('button[aria-label^=キーボードの近道を開く]').click()")
    assert.equal(await run("flow.doc().activeElement?.getAttribute('aria-label')"), '閉じる')
    await run("flow.doc().activeElement.click()")

    const languageShots = process.env.KV_UI_LANGUAGE_SCREENSHOTS
    if (languageShots) await mkdir(languageShots, { recursive: true })
    const languageShot = async (name, width, height, selector) => {
      if (!languageShots) return
      await run(`(async () => {
        const panel = flow.doc().querySelector(${JSON.stringify(selector)})
        await Promise.allSettled(panel.getAnimations().map(animation => animation.finished))
        await new Promise(resolve => panel.ownerDocument.defaultView.requestAnimationFrame(resolve))
      })()`)
      const { data } = await page.send('Page.captureScreenshot', { format: 'png' })
      await writeFile(join(languageShots, `${name}-${width}x${height}.png`), Buffer.from(data, 'base64'))
    }
    for (const [width, height] of SIZES) {
      await page.send('Emulation.setDeviceMetricsOverride', { width, height, deviceScaleFactor: 1, mobile: false })
      await wait(`flow.doc().defaultView.innerWidth === ${width}`, '用語を確認する窓幅に変える')
      await run("flow.doc().querySelector('.mode-switch button:last-child').click()")
      await wait("!!flow.doc().querySelector('.advanced-details dd')", '項目の詳しい情報を開く')
      assert.equal(await run("flow.doc().querySelector('.advanced-details dd').textContent"), 'その他')
      await checkReadableText('.advanced-details dt')
      await checkReadableText('.attachments-section .attachment-limit')
      const weakPassword = ".detail-pane .security-finding.danger"
      assert.equal(await run(`flow.doc().querySelector('${weakPassword} strong').textContent`), '弱いパスワード')
      await checkReadableText(`${weakPassword} > div > span`)
      await checkDetailTextSizes()
      if (readabilityShots) {
        await run(`flow.doc().querySelector('${weakPassword}').scrollIntoView({block:'center', behavior:'instant'})`)
        await readabilityShot('weak-password', width, height)
      }
      const controls = await run(`['.tree-expand:not(:disabled)', '.breadcrumbs button'].map(selector => {
        const box = flow.doc().querySelector(selector).getBoundingClientRect()
        return { width: box.width, height: box.height }
      })`)
      assert.ok(controls.every(box => box.width >= 24 && box.height >= 24), JSON.stringify(controls))
      if (readabilityShots) {
        await run("flow.doc().querySelector('.advanced-details').scrollIntoView({block:'center', behavior:'instant'})")
        await readabilityShot('detail', width, height)
        await run("flow.doc().querySelector('.attachments-section .attachment-limit').scrollIntoView({block:'center', behavior:'instant'})")
        await readabilityShot('attachment', width, height)
      }
      if (languageShots) await run("flow.doc().querySelector('.advanced-details').scrollIntoView({block:'center', behavior:'instant'})")
      await languageShot('detail-environment', width, height, '.advanced-details')
      await run("flow.doc().querySelector('.detail-pane').scrollTop = 0")
      await run("flow.doc().querySelector('.mode-switch button:first-child').click()")
      await wait("!flow.doc().querySelector('.advanced-details')", '通常の詳細表示に戻る')
      await checkDetailTextSizes()

      assert.equal(await run("flow.clickQuickAction('取り込みと書き出し')"), true)
      await wait("flow.openMenuState().label === '取り込みと書き出し'", '取り込みと書き出しを開く')
      assert.equal(await run("flow.clickQuickAction('バックアップ')"), true)
      await wait("!!flow.doc().querySelector('.backup-dialog')", 'バックアップを開く')
      assert.equal(await run("flow.doc().querySelector('.backup-dialog .modal-header .eyebrow')"), null)
      assert.equal(await run("flow.doc().querySelector('.backup-dialog .dialog-lead').textContent.includes('暗号化した共有と個人の金庫')"), true)
      await languageShot('backup', width, height, '.backup-dialog')
      await run("flow.doc().querySelector('.backup-dialog [aria-label=閉じる]').click()")

      assert.equal(await run("flow.clickQuickAction('職員と端末')"), true)
      await wait("flow.openMenuState().label === '職員と端末'", '職員と端末を開く')
      assert.equal(await run("flow.clickQuickAction('自動入力専用で共有')"), true)
      const useOnly = "flow.doc().querySelector('[role=dialog][aria-label=自動入力専用で共有]')"
      await wait(`!!${useOnly}`, '自動入力専用の共有を開く')
      assert.equal(await run(`${useOnly}.querySelector('.modal-header .eyebrow')`), null)
      assert.equal(await run(`${useOnly}.querySelector('th:last-child').textContent`), '入力を許すサイト')
      assert.equal(await run(`${useOnly}.querySelector('select[aria-label=共有する相手]').selectedOptions[0].textContent`), '相手を選ぶ')
      assert.equal(await run(`${useOnly}.querySelector('#use-only-no-recipients').textContent`), '共有できる職員がいません')
      assert.equal(await run(`${useOnly}.querySelector('.use-only-sync-notice strong').textContent`), '先に同期を設定してください')
      assert.equal(await run(`${useOnly}.querySelector('button.primary.wide').disabled`), true)
      assert.equal(await run(`(() => {
        const table = ${useOnly}.querySelector('table')
        const headings = [...table.tHead.rows[0].cells]
        const cells = [...table.tBodies[0].rows[0].cells]
        return headings.every((heading, index) => heading.getBoundingClientRect().left === cells[index].getBoundingClientRect().left)
      })()`), true)
      await languageShot('use-only', width, height, '[role=dialog][aria-label=自動入力専用で共有]')
      await run(`${useOnly}.querySelector('.use-only-sync-notice button').click()`)
      await wait(`!!${syncDialog} && !${useOnly}`, '共有の窓から同期設定へ移る')
      await run(`${syncDialog}.querySelector('.modal-header button').click()`)
      await wait(`!${syncDialog}`, '同期設定を閉じる')
    }
    await page.send('Emulation.setDeviceMetricsOverride', { width: 1180, height: 820, deviceScaleFactor: 1, mobile: false })

    if (languageShots) {
      await wait('flow.doc().defaultView.innerWidth === 1180', '追加写真の幅へ戻す')
      const click = selector => run(`flow.doc().querySelector(${JSON.stringify(selector)}).click()`)
      const capture = async (name, selector, expectedText, scrollTo) => {
        const panel = `flow.doc().querySelector(${JSON.stringify(selector)})`
        await wait(`!!${panel}`, `${name}の窓を開く`)
        if (expectedText) assert.equal(await run(`${panel}.textContent.includes(${JSON.stringify(expectedText)})`), true)
        if (scrollTo) await run(`flow.doc().querySelector(${JSON.stringify(scrollTo)}).scrollIntoView({block:'center', behavior:'instant'})`)
        await languageShot(name, 1180, 820, selector)
      }
      const openFromMenu = async (group, item) => {
        assert.equal(await run(`flow.clickQuickAction(${JSON.stringify(group)})`), true)
        await wait(`flow.openMenuState().label === ${JSON.stringify(group)}`, '下段のメニューを開く')
        assert.equal(await run(`flow.clickQuickAction(${JSON.stringify(item)})`), true)
      }

      await openFromMenu('整理', 'AIに整理してもらう')
      await capture('organize', '.organize-dialog')
      await click('.organize-dialog [aria-label=閉じる]')
      await openFromMenu('取り込みと書き出し', 'この項目を印刷')
      const print = '[aria-label=項目を印刷]'
      await wait("!!flow.doc().querySelector('[aria-label=項目を印刷]')", '印刷の窓を開く')
      for (const [width, height] of [[830, 700], [1180, 820]]) {
        await page.send('Emulation.setDeviceMetricsOverride', { width, height, deviceScaleFactor: 1, mobile: false })
        await wait(`flow.doc().defaultView.innerWidth === ${width}`, '印刷の写真の幅に変える')
        assert.ok(await run(`(() => {
          const panel = flow.doc().querySelector(${JSON.stringify(print)})
          return panel.querySelector('.form-grid').getBoundingClientRect().top -
            panel.querySelector('.confirmation-check').getBoundingClientRect().bottom
        })()`) >= 12)
        await languageShot('print', width, height, print)
      }
      await click('[aria-label=項目を印刷] [aria-label=閉じる]')
      await openFromMenu('職員と端末', '自分の端末を管理')
      await capture('device-pairing', '.pairing-dialog', '金庫データの暗号化に使う鍵', '.pairing-dialog .local-note')
      await click('.pairing-dialog [aria-label=閉じる]')

      await click('.sync-chip')
      await wait(`!!${syncDialog}`, '同期設定を開く')
      await click('.sync-mode-switch button:last-child')
      for (const [width, height] of [[830, 700], [1180, 820]]) {
        await page.send('Emulation.setDeviceMetricsOverride', { width, height, deviceScaleFactor: 1, mobile: false })
        await wait(`flow.doc().defaultView.innerWidth === ${width}`, '同期の写真の幅に変える')
        assert.deepEqual(await run(`(() => {
          const modeButtons = [...flow.doc().querySelectorAll('.sync-mode-switch button')]
          const range = flow.doc().createRange()
          range.selectNode(modeButtons[1].lastChild)
          return { equalWidths: Math.abs(modeButtons[0].offsetWidth - modeButtons[1].offsetWidth) <= 1,
            lines: range.getClientRects().length }
        })()`), { equalWidths: true, lines: 1 })
        await languageShot('sync-connect', width, height, '.sync-dialog')
      }
      await click('.sync-dialog .modal-header button')
      await click('.detail-edit')
      await capture('edit-otp', '.entry-dialog', '接続を仲介するアプリ', '#totp-help')
      await click('.entry-dialog .modal-header [aria-label=閉じる]')

      await click('.topbar button[aria-label=設定]')
      await wait("!!flow.doc().querySelector('.settings-section-nav')", '設定を開く')
      await click('[aria-controls=settings-section-display]')
      await click('.travel-mode-setting button')
      await capture('travel', '[aria-label=旅行モードを入にする]')
      await click('[aria-label=旅行モードを入にする] [aria-label=閉じる]')
      await wait("!!flow.doc().querySelector('.settings-section-nav')", '旅行モードから設定に戻る')
      await click('[aria-controls=settings-section-recovery]')
      await click('.emergency-kit-setting button')
      await capture('emergency-kit', '.emergency-kit-dialog')
      await click('.emergency-kit-dialog [aria-label=閉じる]')
      await wait("!!flow.doc().querySelector('.settings-section-nav')", '緊急キットから設定に戻る')
      await click('.security-settings-dialog [aria-label=閉じる]')
    }

    assert.equal(await run("flow.clickQuickAction('取り込みと書き出し')"), true)
    await wait("flow.openMenuState().label === '取り込みと書き出し' && flow.openMenuState().focused === '他のアプリ・ブラウザから取り込む'", '取り込みと書き出しを開く')
    const firstMenu = await run('flow.openMenuState()')
    assert.equal(firstMenu.itemCount, firstMenu.buttonCount, '一覧の全ボタンがmenuitemになる')
    assert.equal(await run("flow.clickQuickAction('書き出し')"), true)
    await wait("!!flow.doc().querySelector('[aria-label=\"金庫を書き出す\"]') && !flow.doc().querySelector('[role=menu]')", '書き出しの窓を開く')
    const exportDialog = "flow.doc().querySelector('[aria-label=\"金庫を書き出す\"]')"
    if (languageShots) await languageShot('export', 1180, 820, '[aria-label="金庫を書き出す"]')
    const exportButton = `${exportDialog}.querySelector('button[type=submit]')`
    const exportNotice = `${exportDialog}.querySelector('[aria-live=polite]')`
    const exportShots = process.env.KV_EXPORT_SCREENSHOTS
    if (exportShots) await mkdir(exportShots, { recursive: true })
    const captureExport = async (filename) => {
      await run(`(async () => {
        const backdrop = ${exportDialog}.parentElement
        const view = backdrop.ownerDocument.defaultView
        const frame = () => new Promise(resolve => view.requestAnimationFrame(resolve))
        await frame()
        const animations = backdrop.getAnimations({ subtree: true })
          .filter(animation => Number.isFinite(animation.effect.getComputedTiming().endTime))
        await Promise.allSettled(animations.map(animation => animation.finished))
        await frame()
        await frame()
      })()`)
      const { data } = await page.send('Page.captureScreenshot', { format: 'png' })
      await writeFile(join(exportShots, filename), Buffer.from(data, 'base64'))
    }
    const exportFormats = [
      ['CSV', 'CSV形式', false],
      ['CXF', 'CXF形式', false],
      ['KDBX', 'KeePass KDBX形式', true],
    ]
    const numberToExport = Number((await run(`${exportDialog}.querySelector('legend').textContent`)).match(/\d+/u)[0])
    assert.ok(numberToExport > 0)
    for (const [format, label, encrypted] of exportFormats) {
      await run(`${exportDialog}.querySelector('input[aria-label="' + ${JSON.stringify(label)} + '"]').click()`)
      assert.equal(await run(`${exportButton}.textContent.trim()`),
        `${encrypted ? '暗号化して' : '暗号化なしで'} ${numberToExport} 件を書き出す`)
      assert.equal(await run(`${exportButton}.hasAttribute('aria-label')`), false)
      assert.equal(await run(`!!${exportNotice}.querySelector('.lucide-${encrypted ? 'shield-check' : 'triangle-alert'}')`), true)
      assert.match(await run(`${exportNotice}.textContent`), encrypted ? /KeePass 用パスワード/u : new RegExp(format + ' は'))
      const [actualColor, expectedColor] = await run(`(() => {
        const notice = ${exportNotice}
        const view = notice.ownerDocument.defaultView
        const token = '${encrypted ? '--color-accent-soft' : '--color-warning-soft'}'
        const sample = notice.ownerDocument.createElement('span')
        sample.style.backgroundColor = 'var(' + token + ')'
        notice.append(sample)
        const colors = [view.getComputedStyle(notice).backgroundColor, view.getComputedStyle(sample).backgroundColor]
        sample.remove()
        return colors
      })()`)
      assert.equal(actualColor, expectedColor, `${format} の背景色`)
      for (const [width, height] of SIZES) {
        await page.send('Emulation.setDeviceMetricsOverride', { width, height, deviceScaleFactor: 1, mobile: false })
        await wait(`flow.doc().defaultView.innerWidth === ${width}`, `${format} の窓幅を ${width} にする`)
        assert.equal(await run(`${exportDialog}.scrollWidth <= ${exportDialog}.clientWidth`), true, `${format} ${width} の横幅`)
        assert.equal(await run(`(() => {
          const dialog = ${exportDialog}
          const formats = [...dialog.querySelectorAll('input[name=export-format]')].map(input => input.closest('label').getBoundingClientRect())
          const view = dialog.ownerDocument.defaultView
          const textSize = view.getComputedStyle(dialog.querySelector('.form-grid label')).fontSize
          return formats.every((box, index) => box.left === formats[0].left && (index === 0 || box.top >= formats[index - 1].bottom))
            && [...dialog.querySelectorAll('legend')].every(legend => view.getComputedStyle(legend).fontSize === textSize)
        })()`), true, `${format} ${width} の縦一列と小見出し`)
        const exportBody = `${exportDialog}.querySelector('.export-dialog-body')`
        assert.equal(await run(`!!${exportBody}`), true, '書き出しの中身に独立した巻き領域がある')
        await run(`${exportBody}.scrollTop = 0`)
        const controlsInView = `(() => {
          const dialog = ${exportDialog}
          const box = dialog.getBoundingClientRect()
          return [...dialog.querySelectorAll('.modal-header, .modal-actions')].every(control => {
            const bounds = control.getBoundingClientRect()
            return bounds.top >= box.top && bounds.bottom <= box.bottom
          })
        })()`
        assert.equal(await run(controlsInView), true, `${format} ${width} の最初に見出しとボタンが見える`)
        if (exportShots) await captureExport(`${format}-${width}x${height}.png`)
        if (await run(`${exportBody}.scrollHeight > ${exportBody}.clientHeight`)) {
          assert.equal(await run(`(() => {
            const body = ${exportBody}
            const header = ${exportDialog}.querySelector('.modal-header')
            const button = ${exportButton}
            const top = header.getBoundingClientRect().top
            const bottom = button.getBoundingClientRect().bottom
            body.scrollTop = body.scrollHeight
            return body.scrollTop > 0 && header.getBoundingClientRect().top === top
              && button.getBoundingClientRect().bottom === bottom
          })()`), true, `${format} ${width} で中身だけを巻ける`)
        }
        if (exportShots && (format !== 'CXF' || width <= 1000)) await captureExport(`${format}-${width}x${height}-action.png`)
      }
    }
    const sharedChoice = `${exportDialog}.querySelector('input[aria-label="共有を書き出す"]')`
    await run(`${sharedChoice}.click()`)
    assert.equal(await run(`${exportButton}.disabled && ${exportButton}.textContent.trim() === '暗号化して 0 件を書き出す'`), true)
    await page.send('Emulation.setDeviceMetricsOverride', { width: 1180, height: 820, deviceScaleFactor: 1, mobile: false })
    await run("flow.doc().querySelector('[aria-label=\"金庫を書き出す\"] [aria-label=閉じる]').click()")
    await wait("!flow.doc().querySelector('[aria-label=\"金庫を書き出す\"]') && flow.doc().activeElement?.textContent.trim() === '取り込みと書き出し'",
      '書き出しの窓を閉じてまとまりへ戻る')

    assert.equal(await run("flow.clickQuickAction('取り込みと書き出し')"), true)
    await wait("flow.openMenuState().label === '取り込みと書き出し'", '取り込みと書き出しを開き直す')
    assert.equal(await run("flow.clickQuickAction('職員と端末', true)"), true)
    await wait("flow.openMenuState().count === 1 && flow.openMenuState().label === '職員と端末'", '右端のまとまりだけを開く')
    const rightMenu = await run('flow.openMenuState()')
    assert.equal(rightMenu.focused, '自分の端末を管理', '別のまとまりへ移ると、その先頭項目へ焦点が移る')
    assert.equal(rightMenu.itemCount, rightMenu.buttonCount, '右端の一覧も全ボタンがmenuitemになる')
    assert.equal(rightMenu.top >= 0 && rightMenu.right <= 1180 && rightMenu.bottom <= rightMenu.triggerTop, true,
      '右端の一覧が窓内で下段の上へ開く')

    const staffShots = process.env.KV_STAFF_DEVICES_SCREENSHOTS
    if (staffShots) await mkdir(staffShots, { recursive: true })
    const staffShot = async (name, width, height) => {
      if (!staffShots) return
      await run("new Promise(resolve => flow.doc().defaultView.requestAnimationFrame(resolve))")
      const { data } = await page.send('Page.captureScreenshot', { format: 'png' })
      await writeFile(join(staffShots, `${name}-${width}x${height}.png`), Buffer.from(data, 'base64'))
    }
    assert.equal(await run("!!flow.doc().querySelector('.topbar [aria-label=管理者管理]')"), false, '上段に重複した入口がない')
    for (const [width, height] of SIZES) {
      await page.send('Emulation.setDeviceMetricsOverride', { width, height, deviceScaleFactor: 1, mobile: false })
      await wait(`flow.doc().defaultView.innerWidth === ${width}`, '職員と端末の窓幅を変える')
      await run("flow.doc().querySelector('.topbar [aria-label=設定]').click()")
      await wait("!!flow.doc().querySelector('.security-settings-dialog[open]')", '設定を開く')
      await run("flow.doc().querySelector('[aria-controls=settings-section-connections]').click()")
      const settingsEntry = "Array.from(flow.doc().querySelectorAll('#settings-section-connections button')).find(button => button.querySelector('strong')?.textContent === '職員と端末')"
      await wait(`!!${settingsEntry}`, 'つなぐ先に職員と端末の入口がある')
      await run(`(async () => {
        const dialog = flow.doc().querySelector('.security-settings-dialog')
        await Promise.allSettled(dialog.getAnimations().map(animation => animation.finished))
      })()`)
      assert.deepEqual(await run(`(() => {
        const doc = flow.doc()
        const style = doc.defaultView.getComputedStyle(doc.querySelector('.security-settings-dialog'))
        const rows = Array.from(doc.querySelectorAll('#settings-section-connections .action-menu-list button'))
        const pixel = doc.createElement('canvas').getContext('2d')
        pixel.fillStyle = style.backgroundColor
        pixel.fillRect(0, 0, 1, 1)
        return {
          opacity: style.opacity,
          backgroundAlpha: pixel.getImageData(0, 0, 1, 1).data[3],
          rows: rows.length,
          descriptions: rows.every(row => row.querySelector('strong') && row.querySelector('small') &&
            row.querySelectorAll('svg').length === 2),
          gap: rows.length === 2 && rows[1].getBoundingClientRect().top > rows[0].getBoundingClientRect().bottom,
        }
      })()`), { opacity: '1', backgroundAlpha: 255, rows: 2, descriptions: true, gap: true },
      '設定は透けず、説明と矢印のある行の間に余白がある')
      await staffShot('connections', width, height)
      await run(`${settingsEntry}.click()`)
      await wait("!flow.doc().querySelector('.security-settings-dialog[open]') && flow.openMenuState().label === '職員と端末'", '設定から下段と同じ入口を開く')
      await wait("flow.openMenuState().focused === '自分の端末を管理'", '操作の先頭に焦点が入る')
      assert.equal(await run("Array.from(flow.doc().querySelectorAll('[role=menu] [role=menuitem]')).some(button => button.textContent.trim() === '管理者を移譲')"), true)
      await staffShot('after-settings', width, height)
      assert.equal(await run("flow.clickQuickAction('職員と端末')"), true)
      await wait("flow.openMenuState().count === 0", '設定から開いたメニューを閉じる')
      assert.equal(await run("flow.clickQuickAction('職員と端末')"), true)
      await wait("flow.openMenuState().focused === '自分の端末を管理'", '下段からも同じメニューを開く')
      await staffShot('staff-devices', width, height)
    }
    await page.send('Emulation.setDeviceMetricsOverride', { width: 1180, height: 820, deviceScaleFactor: 1, mobile: false })

    assert.equal(await run("flow.clickQuickAction('整理', true)"), true)
    await wait("flow.openMenuState().count === 1 && flow.openMenuState().label === '整理'", '整理だけを開く')
    assert.equal(await run("flow.doc().querySelector('[role=menuitem][aria-pressed]') === null"), true,
      '一覧のアーカイブ操作を切替ボタンとして読み上げさせない')

    assert.equal(await run("flow.clickQuickAction('アーカイブ')"), true)
    const archiveReturn = "flow.doc().querySelector('.pane-heading .archive-return')"
    const archiveTree = "flow.doc().querySelector('.tree-collection [data-collection=archive]')"
    const archiveMenu = "flow.doc().querySelector('.detail-action-menu summary')"
    const archiveAction = label => `Array.from(flow.doc().querySelectorAll('.detail-action-menu[open] button')).find(button => button.textContent.trim() === ${JSON.stringify(label)})`
    const archiveItem = "Array.from(flow.doc().querySelectorAll('.entry-card')).find(button => button.textContent.includes('窓の試験'))"
    const archiveShots = process.env.KV_ARCHIVE_SCREENSHOTS
    if (archiveShots) await mkdir(archiveShots, { recursive: true })
    const archiveShot = async (name, width, height) => {
      if (!archiveShots) return
      await run("new Promise(resolve => flow.doc().defaultView.requestAnimationFrame(resolve))")
      const { data } = await page.send('Page.captureScreenshot', { format: 'png' })
      await writeFile(join(archiveShots, `${name}-${width}x${height}.png`), Buffer.from(data, 'base64'))
    }
    const resizeArchive = async (width, height) => {
      await page.send('Emulation.setDeviceMetricsOverride', { width, height, deviceScaleFactor: 1, mobile: false })
      await wait(`flow.doc().defaultView.innerWidth === ${width}`, 'アーカイブ一覧の窓幅を変える')
    }
    await wait(`!!${archiveReturn}`, '戻るボタンが一覧の見出しに出る', 2000)
    assert.equal(await run(`${archiveTree}?.getAttribute('aria-pressed') === 'true' &&
      ${archiveTree}.querySelector('.tree-collection-count').textContent === '0'`), true, '空の一覧を開いている間は木に選択済みの0件が出る')
    assert.equal(await run(`(() => {
      const empty = flow.doc().querySelector('.list-pane .empty-state')
      return !!empty.querySelector('.lucide-archive') && empty.textContent.includes('アーカイブした項目はありません') &&
        empty.textContent.includes('メニューの「アーカイブ」で、ここへ移せます')
    })()`), true, '空の一覧には箱と移し方が出る')
    for (const [width, height] of SIZES) {
      await resizeArchive(width, height)
      assert.equal(await run(`(() => {
        const button = ${archiveReturn}
        const bounds = button.getBoundingClientRect()
        const sortBounds = button.parentElement.querySelector('select').getBoundingClientRect()
        return button.textContent.trim() === '通常の一覧に戻る' && bounds.left >= sortBounds.right &&
          bounds.right <= ${width} && Math.abs(sortBounds.top - bounds.top) < 1 &&
          Math.abs(sortBounds.height - bounds.height) < 1
      })()`), true, '戻るボタンは見出しと同じ行に見える')
      await archiveShot('archive', width, height)
    }
    await resizeArchive(1180, 820)
    await run(`${archiveReturn}.click()`)
    await wait(`!${archiveReturn}`, '通常の一覧に戻ると戻るボタンが消える')
    assert.equal(await run(`!${archiveTree}`), true, '閉じていると0件は木に出ない')
    await run(`${archiveItem}.click()`)
    await wait(`!!${archiveMenu}`, '通常の一覧から試験項目を開く')
    await run(`${archiveMenu}.click()`)
    await run(`${archiveAction('アーカイブする')}.click()`)
    await wait(`${archiveTree}?.querySelector('.tree-collection-count').textContent === '1'`, '木にアーカイブ1件が出る')
    await run(`${archiveTree}.click()`)
    await wait(`${archiveTree}.getAttribute('aria-pressed') === 'true' && !!${archiveItem}`, '木の選択とアーカイブ一覧の1件を確認')
    await wait("!flow.doc().querySelector('.notice-toast')", '移動のお知らせが消えてから撮る')
    for (const [width, height] of SIZES) {
      await resizeArchive(width, height)
      await archiveShot('archive-item', width, height)
    }
    await run(`${archiveItem}.click()`)
    await wait(`!!${archiveMenu}`, 'アーカイブした項目の詳細を開く')
    assert.equal(await run("flow.doc().querySelector('.detail-title .archived-item-chip')?.textContent"), 'アーカイブ済み')
    await run(`${archiveMenu}.click()`)
    await wait(`!!${archiveAction('アーカイブから戻す')}`, '詳細の操作にアーカイブから戻すが出る')
    for (const [width, height] of SIZES) {
      await resizeArchive(width, height)
      assert.equal(await run(`!!${archiveAction('アーカイブから戻す')}`), true)
      await archiveShot('archive-detail', width, height)
    }
    await resizeArchive(1180, 820)
    await run(`${archiveAction('アーカイブから戻す')}.click()`)
    await wait(`${archiveTree}?.querySelector('.tree-collection-count').textContent === '0'`, '最後の項目を戻すと木の件数が0になる')
    await run(`${archiveReturn}.click()`)
    await wait(`!${archiveTree}`, '通常の一覧に戻ると木の0件が消える')
    await run(`${archiveItem}.click()`)
    await wait("!!flow.doc().querySelector('.detail-edit')", '通常の一覧から戻した項目を開く')

    const discardDialog = "flow.doc().querySelector('[aria-labelledby=entry-discard-title][open]')"
    const openEditor = async () => {
      await run("flow.doc().querySelector('.detail-edit').click()")
      await wait(`!!${entryEditor}`, '項目の編集を開く')
    }
    const clickCancel = () => run(`${entryEditor}.querySelector('.modal-actions button[type=button]').click()`)
    const editName = value => run(`flow.fillEntryName(${JSON.stringify(value)})`)
    const pressEscape = async () => {
      await page.send('Input.dispatchKeyEvent', { type: 'rawKeyDown', key: 'Escape', code: 'Escape', windowsVirtualKeyCode: 27 })
      await page.send('Input.dispatchKeyEvent', { type: 'keyUp', key: 'Escape', code: 'Escape', windowsVirtualKeyCode: 27 })
    }

    await openEditor()
    await editName('別の名前')
    await editName('窓の試験')
    await clickCancel()
    await wait(`!${entryEditor} && !${discardDialog}`, '元に戻した項目は確認なしで閉じる')

    await openEditor()
    await editName('書きかけの名前')
    await clickCancel()
    assert.equal(await run(`!!${discardDialog}`), true, '変更後のキャンセルで破棄を確認する')
    assert.equal(await run('flow.doc().activeElement?.textContent.trim()'), '編集に戻る')
    await pressEscape()
    await wait(`!${discardDialog} && !!${entryEditor}`, '確認窓でのEscapeは編集へ戻る')
    assert.equal(await run(`${entryEditor}.querySelector('input[required]').value`), '書きかけの名前')
    await run(`${entryEditor}.querySelector('input[required]').focus()`)
    await pressEscape()
    await wait(`!!${discardDialog}`, '編集窓でのEscapeは破棄を確認する')
    await run(`[...${discardDialog}.querySelectorAll('button')].find(button => button.textContent.trim() === '変更を捨てる').click()`)
    await wait(`!${entryEditor} && !${discardDialog}`, '破棄を選ぶと閉じる')
    await openEditor()
    assert.equal(await run(`${entryEditor}.querySelector('input[required]').value`), '窓の試験')
    await clickCancel()

    for (const width of [820, 760, 390]) {
      await page.send('Emulation.setDeviceMetricsOverride', { width, height: 820, deviceScaleFactor: 1, mobile: false })
      await wait(`flow.doc().defaultView.innerWidth === ${width}`, '狭い画面へ切り替える')
      const mobileMenu = "[...flow.doc().querySelectorAll('.mobile-nav button')].find(button => button.textContent.trim() === 'メニュー')"
      const actions = "flow.doc().querySelector('.quick-actions')"
      assert.equal(await run(`!!${mobileMenu}?.getClientRects().length`), true, '下の帯にメニューがある')
      assert.equal(await run(`!!${actions}.getClientRects().length`), false, 'メニューを開くまでは操作を隠す')
      await run(`${mobileMenu}.click()`)
      await wait(`${mobileMenu}.getAttribute('aria-current') === 'page'`, 'メニューが選ばれる')
      const menuLayout = await run('flow.quickActionsLayout()')
      assert.deepEqual(menuLayout.labels, ['取り込みと書き出し', '整理', '自動入力と鍵', '職員と端末'])
      assert.equal(menuLayout.count, 5, 'キーボードの近道も開ける')
      assert.equal(await run(`${actions}.scrollWidth <= ${actions}.clientWidth`), true, '横にはみ出さない')
      assert.equal(await run("flow.clickQuickAction('取り込みと書き出し')"), true)
      await wait("flow.openMenuState().focused === '他のアプリ・ブラウザから取り込む'", '操作の先頭へ焦点が移る')
      assert.equal(await run("flow.clickQuickAction('書き出し')"), true)
      const exportDialog = `flow.doc().querySelector('[aria-label="金庫を書き出す"]')`
      await wait(`!!${exportDialog}`, '狭い画面から書き出しを開く')
      await run(`${exportDialog}.querySelector('[aria-label=閉じる]').click()`)
      await wait("flow.doc().activeElement?.textContent.trim() === '取り込みと書き出し'", 'メニューの操作へ戻る')
      await run("[...flow.doc().querySelectorAll('.mobile-nav button')].find(button => button.textContent.trim() === '一覧').click()")
      await wait(`!${actions}.getClientRects().length`, '一覧へ戻るとメニューを隠す')
    }
  } finally {
    for (const client of clients) client.close()
    try { await browser?.shutdown() } finally { await server.close() }
  }
})
