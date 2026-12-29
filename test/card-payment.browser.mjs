import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import { mkdir, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises'
import { createServer } from 'node:https'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { attach, closeTarget, evaluate, extensionDirectory, focusBrowserWindow, freePort, isolatedExtensionCopy, launchChromium, openAutoTypeFallbackPopup, openTarget, retry } from '../extension/e2e/harness.mjs'
import { captureTestSite } from '../extension/e2e/capture-test-site.mjs'
import { startLoopbackTestProxy } from '../extension/e2e/loopback-test-proxy.mjs'
import { decodeBrokerToken } from '../broker/dist/config.js'
import { createHttpBridge, listenHttpBridge } from '../broker/dist/http-bridge.js'
import { BrokerStore } from '../broker/dist/store.js'

const form = `<form action="/checkout" method="post">
  <input name="number" autocomplete="cc-number">
  <input name="name" autocomplete="cc-name">
  <input name="code" autocomplete="cc-csc">
</form>`
const totals = `<p itemprop="seller">Fixture Shop</p>
  <p itemprop="totalPaymentDue"><span itemprop="priceCurrency">USD</span> <span itemprop="price">19.50</span></p>`
const source = await readFile(new URL('../extension/structured-fill.js', import.meta.url), 'utf8')
const fields = [
  { purpose: 'card-number', value: '4' + '1'.repeat(15) },
  { purpose: 'card-holder', value: 'FIXTURE CARD' },
  { purpose: 'card-cvc', value: '123' },
]
const manualDisplay = '<p id="manual-total">19.50 USD</p>'
const stripeKey = process.env.KV_E2E_STRIPE_PUBLISHABLE_KEY?.trim()
const stripeReviewDirectory = process.env.KV_E2E_STRIPE_REVIEW_DIR
const stripeHosts = ['js.stripe.com', 'api.stripe.com', 'm.stripe.com', 'm.stripe.network', 'r.stripe.com',
  'q.stripe.com', 'b.stripecdn.com', 'fonts.googleapis.com', 'fonts.gstatic.com']
let site
let origin
let checkout
let server
let proxy
let brokerPort
let submissions = 0

test.before(async () => {
  site = await captureTestSite()
  assert.equal(site.protocol, 'https')
  const embeddedHost = site.host === 'localhost' ? '127.0.0.1' : 'localhost'
  server = createServer(site.tls, (request, response) => {
    if (request.method === 'POST') {
      submissions += 1
      response.writeHead(405).end()
      return
    }
    const path = new URL(request.url, origin).pathname
    const display = path === '/manual' ? manualDisplay : totals
    const embeddedOrigin = `https://${embeddedHost}:${server.address().port}`
    const payment = path === '/embedded' || path === '/stripe-foreign-parent'
      ? `<iframe src="${embeddedOrigin}${path === '/embedded' ? '/checkout' : '/stripe'}"></iframe>
         <script>
           addEventListener('message', event => {
             if (event.origin === ${JSON.stringify(embeddedOrigin)} && event.data === 'stripe-test-ready') {
               document.body.dataset.stripeReady = 'true';
             }
           });
         </script>`
      : path === '/stripe' && /^pk_test_[A-Za-z0-9]+$/u.test(stripeKey ?? '')
      ? `<div id="stripe-card"></div><script src="https://js.stripe.com/v3/"></script>
         <script>
           const card = Stripe(${JSON.stringify(stripeKey)}).elements().create('card', { hidePostalCode: true });
           card.on('ready', () => {
             document.body.dataset.stripeReady = 'true';
             if (window.parent !== window) window.parent.postMessage('stripe-test-ready', '*');
           });
           card.on('change', event => {
             document.body.dataset.stripeBrand = event.brand;
             document.body.dataset.stripeComplete = String(event.complete);
           });
           card.mount('#stripe-card');
         </script>`
      : form
    response.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' })
      .end(`<!doctype html><title>Test checkout</title>${display}${payment}`)
  })
  await new Promise((resolve, reject) => server.once('error', reject).listen(0, '127.0.0.1', resolve))
  const sitePort = server.address().port
  origin = `https://${site.host}:${sitePort}`
  checkout = `${origin}/checkout`
  brokerPort = await freePort()
  proxy = await startLoopbackTestProxy([sitePort, brokerPort],
    ['127.0.0.1', 'localhost'].includes(site.host) ? {} : { mappedHost: site.host })
})

async function captureStripeReviewMarkup(markup, state, debugPort, clients) {
  if (markup === null) return
  await mkdir(stripeReviewDirectory, { recursive: true })
  // Chromium action popups cannot resize through CDP. Use the rendered popup markup and its stylesheet in a tab.
  const stylesheet = await readFile(join(extensionDirectory, 'popup.css'), 'utf8')
  const target = await openTarget(debugPort, 'about:blank')
  const preview = await attach(target, clients, ['Runtime', 'Page'])
  try {
    const { frameTree } = await preview.send('Page.getFrameTree')
    await preview.send('Page.setDocumentContent', { frameId: frameTree.frame.id,
      html: `<!doctype html><html lang="ja"><meta charset="utf-8"><style>${stylesheet}</style><body>${markup}</body></html>` })
    for (const width of [390, 830, 1180, 1366]) {
      await preview.send('Emulation.setDeviceMetricsOverride', { width, height: 760, deviceScaleFactor: 1, mobile: false })
      assert.equal(await evaluate(preview, 'document.documentElement.scrollWidth <= innerWidth'), true)
      const { data } = await preview.send('Page.captureScreenshot', { format: 'png' })
      await writeFile(join(stripeReviewDirectory, `${state}-${width}.png`), Buffer.from(data, 'base64'))
    }
  } finally {
    await closeTarget(debugPort, target.id)
  }
}

test('Stripe test-mode fills the official frame and rejects a foreign frame without payment submission', {
  skip: !stripeKey && 'Set KV_E2E_STRIPE_PUBLISHABLE_KEY to a Stripe test-mode publishable key',
  timeout: 120_000,
}, async () => {
  assert.match(stripeKey, /^pk_test_[A-Za-z0-9]+$/u)
  const clients = []
  const directory = await mkdtemp(join(tmpdir(), 'kv-stripe-observer-'))
  let browser
  let stripeProxy
  let bridge
  try {
    const extensionPath = await isolatedExtensionCopy(extensionDirectory, directory)
    const manifestPath = join(extensionPath, 'manifest.json')
    const manifest = JSON.parse(await readFile(manifestPath, 'utf8'))
    // Only the test copy observes real requests. The product extension does not need webRequest.
    manifest.permissions.push('webRequest')
    manifest.host_permissions.push(...stripeHosts.map(host => `https://${host}/*`), `https://${site.host}/*`)
    await writeFile(manifestPath, JSON.stringify(manifest))
    const sitePort = server.address().port
    stripeProxy = await startLoopbackTestProxy([sitePort, brokerPort], {
      httpsHosts: stripeHosts, ...(['127.0.0.1', 'localhost'].includes(site.host) ? {} : { mappedHost: site.host }),
    })
    browser = await launchChromium({ profilePrefix: 'kv-stripe-live-', clients, headless: true, extensionPath,
      loopbackProxy: stripeProxy.url, directPorts: [brokerPort], certificateSpkiPins: [site.tls.spkiPin] })
    const { debugPort, extensionId, worker } = browser
    const token = randomBytes(32).toString('base64url')
    const store = new BrokerStore()
    bridge = createHttpBridge({ port: brokerPort, token: decodeBrokerToken(token),
      extensionOrigin: `chrome-extension://${extensionId}` }, store)
    await listenHttpBridge(bridge, brokerPort)
    await retry(() => evaluate(worker, 'Boolean(globalThis.chrome?.storage?.local)'), 'Extension storage did not start')
    await evaluate(worker, `(() => {
      globalThis.stripeRequests = { observed: 0, submitted: 0 };
      chrome.webRequest.onBeforeRequest.addListener(({ url, method }) => {
        stripeRequests.observed++;
        const path = new URL(url).pathname;
        if (method === 'POST' && /\\/(?:confirm|payment_intents|setup_intents|payment_methods|tokens)(?:\\/|$)/u.test(path)) {
          stripeRequests.submitted++;
        }
      }, { urls: ${JSON.stringify(stripeHosts.map(host => `https://${host}/*`))} });
      return chrome.storage.local.set({ keyVaultSettings: ${JSON.stringify({ appOrigin: origin, aiBrokerEnabled: true,
        brokerUrl: `http://127.0.0.1:${brokerPort}`, integrationToken: token })} });
    })()`)
    const page = await attach(await openTarget(debugPort, 'about:blank'), clients, ['Page', 'Runtime'])
    const stripeFields = [
      { purpose: 'card-number', value: '4242'.repeat(4) },
      { purpose: 'card-expiry', value: '12/39' },
      { purpose: 'card-cvc', value: '123' },
    ]
    async function openPayment(path) {
      const url = origin + path
      await page.send('Page.navigate', { url })
      await retry(() => evaluate(page, `location.href === ${JSON.stringify(url)} && document.readyState === 'complete'`),
        'Payment page did not load')
      if (path.startsWith('/stripe')) await retry(() => evaluate(page, "document.body.dataset.stripeReady === 'true'"), 'Stripe Elements did not load')
      const synced = await evaluate(page, `new Promise(resolve => chrome.runtime.sendMessage(${JSON.stringify(extensionId)}, ${JSON.stringify({
        type: 'KV_SYNC_SESSION', credentials: [], expiresAt: Date.now() + 300_000,
        fillItems: [{ id: 'fixture-stripe-card', title: 'Stripe 試験カード', space: 'personal', path: '個人 / 試験', kind: 'card',
          fields: stripeFields.map(field => ({ ...field, label: field.purpose })) }],
      })}, resolve))`)
      assert.equal(synced?.ok, true)
      const popup = await attach(await openAutoTypeFallbackPopup(page, debugPort, extensionId, worker), clients, ['Page', 'Runtime'])
      await retry(async () => {
        await focusBrowserWindow(worker)
        return evaluate(popup, `chrome.tabs.query({ active:true, currentWindow:true }).then(([tab]) =>
          chrome.runtime.sendMessage({ type:'KV_AI_PENDING', tabId:tab.id })).then(response => response?.ok === true)`)
      }, 'Popup could not bind the checkout')
      const request = store.requestCardFill({ amount: '19.50', currency: 'USD' })
      await popup.send('Page.reload')
      return { popup, request }
    }

    const foreign = await openPayment('/embedded')
    await retry(() => evaluate(foreign.popup, "document.querySelector('.approval-warning')?.textContent.includes('公式の入力先')"),
      'The foreign payment frame was not visibly refused')
    assert.equal(store.requestStatus(foreign.request.requestHandle).resultCode, 'PAYMENT_NOT_FOUND')
    const foreignMarkup = stripeReviewDirectory ? await evaluate(foreign.popup, 'document.body.innerHTML') : null
    await evaluate(foreign.popup, 'window.close()').catch(() => undefined)

    const foreignParent = await openPayment('/stripe-foreign-parent')
    await retry(() => evaluate(foreignParent.popup, "document.querySelector('.approval-warning')?.textContent.includes('公式の入力先')"),
      'The Stripe frame under a foreign ancestor was not visibly refused')
    assert.equal(store.requestStatus(foreignParent.request.requestHandle).resultCode, 'PAYMENT_NOT_FOUND')
    await evaluate(foreignParent.popup, 'window.close()').catch(() => undefined)

    const selected = await openPayment('/stripe')
    await retry(() => evaluate(selected.popup, 'Boolean(document.querySelector(".ai-request select"))'),
      'Stripe approval did not appear')
    assert.match(await evaluate(selected.popup, "document.querySelector('.ai-request').textContent"), /https:\/\/js\.stripe\.com/u)
    const approvalMarkup = stripeReviewDirectory ? await evaluate(selected.popup, 'document.body.innerHTML') : null
    await evaluate(selected.popup, `(() => {
      const picker = document.querySelector('.ai-request select');
      picker.value = 'fixture-stripe-card';
      picker.dispatchEvent(new Event('change'));
      document.querySelector('.ai-request .approve').click();
    })()`)
    await retry(() => store.requestStatus(selected.request.requestHandle).status === 'FILLED',
      'The broker did not record Stripe input')
    await retry(() => evaluate(page, "document.body.dataset.stripeBrand === 'visa'"), 'Stripe did not receive the number')
    const readFrameStates = () => evaluate(worker, `chrome.tabs.query({ active: true, lastFocusedWindow: true }).then(([tab]) =>
      chrome.scripting.executeScript({ target: { tabId: tab.id, allFrames: true }, func: () => {
        const number = document.querySelector('[autocomplete="cc-number"]');
        if (location.origin !== 'https://js.stripe.com' || !number) return null;
        return { number: number.value.replace(/\\D/gu, '') === '4242'.repeat(4),
          expiry: document.querySelector('[autocomplete="cc-exp"]').value.replace(/\\D/gu, ''),
          cvcEmpty: document.querySelector('[autocomplete="cc-csc"]').value === '' };
      } }).then(frames => frames.map(frame => frame.result).filter(Boolean)))`)
    await retry(async () => {
      const [frame, ...others] = await readFrameStates()
      return others.length === 0 && frame?.number && frame.expiry === '1239' && frame.cvcEmpty
    }, 'Stripe did not retain the test number and expiry with CVC empty')
    const network = await evaluate(worker, 'stripeRequests')
    assert.ok(network.observed > 0)
    assert.equal(network.submitted, 0)
    assert.equal(submissions, 0)
    await captureStripeReviewMarkup(foreignMarkup, 'foreign-frame-rejected', debugPort, clients)
    await captureStripeReviewMarkup(approvalMarkup, 'official-frame-approval', debugPort, clients)
  } finally {
    for (const client of clients) client.close()
    try { await browser?.shutdown() } finally {
      if (bridge?.listening) await new Promise(resolve => bridge.close(resolve))
      await stripeProxy?.close()
      await rm(directory, { recursive: true, force: true })
    }
  }
})

test.after(async () => {
  await proxy?.close()
  if (server?.listening) await new Promise(resolve => server.close(resolve))
})

test('payment authorization is tied to one checkout in Chromium', { timeout: 60_000 }, async (group) => {
  const clients = []
  const browser = await launchChromium({ profilePrefix: 'kv-card-payment-', clients, headless: true, withExtension: false,
    loopbackProxy: proxy.url, certificateSpkiPins: [site.tls.spkiPin] })
  try {
    const page = await attach(await openTarget(browser.debugPort, 'about:blank'), clients, ['Page', 'Runtime'])
    const run = (script) => evaluate(page, script)
    const open = async (url = checkout) => {
      await page.send('Page.navigate', { url })
      await retry(() => run(`location.href === ${JSON.stringify(url)} && document.readyState === 'complete'`), 'Checkout fixture did not open')
      await run(source)
    }
    const inspect = (expected = {}) => run(`__keyVaultStructuredFill.observePayment(${JSON.stringify(expected)})`)
    const fill = (paymentId, includeSecurityCode = false) => run(`__keyVaultStructuredFill.fillPayment(${JSON.stringify({ paymentId, fields, includeSecurityCode })})`)
    await group.test('uses the browser host and page total and fills one time without submitting', async () => {
      await open()
      const context = await inspect({ host: site.host, merchant: 'Fixture Shop', amount: '19.50', currency: 'USD' })
      assert.equal(context.ok, true)
      assert.deepEqual(context.payment, { host: site.host, merchant: 'Fixture Shop', amount: '19.50', currency: 'USD' })
      await run(`globalThis.submitted = 0; document.querySelector('form').addEventListener('submit', () => { submitted++; })`)
      assert.equal((await fill(context.paymentId)).ok, true)
      assert.deepEqual(await run(`[document.querySelector('[name=number]').value, document.querySelector('[name=name]').value, document.querySelector('[name=code]').value, submitted]`),
        [fields[0].value, fields[1].value, '', 0])
      assert.equal((await fill(context.paymentId, true)).error, 'PAYMENT_EXPIRED')
      assert.equal(submissions, 0)
    })
    await group.test('rejects a different amount or seller and never returns card values', async () => {
      await open()
      for (const expected of [{ host: 'other-fixture.test' }, { merchant: 'Another shop' }, { amount: '20.00' }, { currency: 'JPY' }]) {
        assert.deepEqual(await inspect(expected), { ok: false, error: 'PAYMENT_MISMATCH' })
      }
      const context = await inspect()
      await run(`document.querySelector('[itemprop=price]').textContent = '20.00'`)
      assert.deepEqual(await fill(context.paymentId), { ok: false, error: 'PAYMENT_CHANGED' })
      assert.equal(await run(`document.querySelector('[name=number]').value`), '')
    })
    await group.test('checks the selected total and values typed on the device', async () => {
      await open(`${origin}/manual`)
      assert.equal((await inspect()).manualSelectionNeeded, true)
      await run("window.getSelection().selectAllChildren(document.querySelector('#manual-total'))")
      const context = await inspect({ amount: '19.5', currency: 'USD' })
      assert.equal(context.manualTotal, true)
      const attempt = (paymentId, manualTotal) => run(`__keyVaultStructuredFill.fillPayment(${JSON.stringify({
        paymentId, fields, manualTotal,
      })})`)
      const correctTotal = { amount: '19.5', currency: 'USD' }
      assert.equal((await attempt(context.paymentId, { ...correctTotal, amount: '19.51' })).error, 'PAYMENT_MISMATCH')
      assert.equal((await attempt(context.paymentId, correctTotal)).error, 'PAYMENT_EXPIRED')
      const currencyCheck = await inspect()
      assert.equal((await attempt(currencyCheck.paymentId, { ...correctTotal, currency: 'EUR' })).error, 'PAYMENT_MISMATCH')
      assert.equal(await run("document.querySelector('[name=number]').value"), '')
      const fresh = await inspect()
      assert.equal((await attempt(fresh.paymentId, correctTotal)).ok, true)
      assert.equal(await run("document.querySelector('[name=number]').value"), fields[0].value)
      assert.equal((await attempt(fresh.paymentId, correctTotal)).error, 'PAYMENT_EXPIRED')
    })
    await group.test('refuses a changed selected total before writing the card', async () => {
      await open(`${origin}/manual`)
      await run("window.getSelection().selectAllChildren(document.querySelector('#manual-total'))")
      const context = await inspect()
      await run("document.querySelector('#manual-total').textContent = '20.00 USD'")
      const result = await run(`__keyVaultStructuredFill.fillPayment(${JSON.stringify({
        paymentId: context.paymentId, fields, manualTotal: { amount: '19.50', currency: 'USD' },
      })})`)
      assert.equal(result.error, 'PAYMENT_CHANGED')
      assert.equal(await run("document.querySelector('[name=number]').value"), '')
    })
    await group.test('rejects identical replacement nodes, ambiguous fields and embedded checkout', async () => {
      await open()
      const context = await inspect()
      await run(`document.querySelector('form').outerHTML = ${JSON.stringify(form)}`)
      assert.deepEqual(await fill(context.paymentId), { ok: false, error: 'PAYMENT_CHANGED' })
      await run(`document.querySelector('form').append(document.querySelector('[name=number]').cloneNode())`)
      assert.equal((await inspect()).ok, false)
      await open(`${origin}/embedded`)
      assert.equal((await inspect()).ok, false)
    })
  } finally {
    for (const client of clients) client.close()
    await browser.shutdown()
  }
})

test('popup confirms a selected total and the broker reports only the outcome', { timeout: 60_000 }, async () => {
  const clients = []
  const port = brokerPort
  const browser = await launchChromium({ profilePrefix: 'kv-card-approval-', clients, headless: true, directPorts: [port],
    loopbackProxy: proxy.url, certificateSpkiPins: [site.tls.spkiPin] })
  const token = randomBytes(32).toString('base64url')
  const store = new BrokerStore()
  const bridge = createHttpBridge({
    port, token: decodeBrokerToken(token), extensionOrigin: `chrome-extension://${browser.extensionId}`,
  }, store)
  try {
    await listenHttpBridge(bridge, port)
    const { debugPort, extensionId, worker } = browser
    await retry(() => evaluate(worker, 'Boolean(globalThis.chrome?.storage?.local)'), 'Extension storage did not start')
    await evaluate(worker, `chrome.storage.local.set({ keyVaultSettings: ${JSON.stringify({
      appOrigin: origin, aiBrokerEnabled: true, brokerUrl: `http://127.0.0.1:${port}`, integrationToken: token,
    })} })`)
    const page = await attach(await openTarget(debugPort, 'about:blank'), clients, ['Page', 'Runtime'])
    const manualUrl = `${origin}/manual`
    await page.send('Page.navigate', { url: manualUrl })
    await retry(() => evaluate(page, `location.href === ${JSON.stringify(manualUrl)} && document.readyState === 'complete'`), 'Checkout did not open')
    const synced = await evaluate(page, `new Promise(resolve => chrome.runtime.sendMessage(${JSON.stringify(extensionId)}, ${JSON.stringify({
      type: 'KV_SYNC_SESSION', credentials: [], expiresAt: Date.now() + 300_000,
      fillItems: [{ id: 'fixture-card', title: '試験カード', space: 'personal', path: '個人 / 試験', kind: 'card',
        fields: fields.map(field => ({ ...field, label: field.purpose })) }],
    })}, resolve))`)
    assert.equal(synced?.ok, true)
    const popup = await attach(await openAutoTypeFallbackPopup(page, debugPort, extensionId, worker), clients, ['Page', 'Runtime'])
    await retry(async () => {
      await focusBrowserWindow(worker)
      return evaluate(popup, `chrome.tabs.query({ active:true, currentWindow:true }).then(([tab]) =>
        chrome.runtime.sendMessage({ type:'KV_AI_PENDING', tabId:tab.id })).then(response => response?.ok === true)`)
    }, 'Popup could not bind the checkout')
    const mismatch = store.requestCardFill({ amount: '20.00' })
    const requested = store.requestCardFill({ amount: '19.50', currency: 'USD' })
    await popup.send('Page.reload')
    await retry(() => evaluate(popup, "document.querySelector('.ai-request')?.textContent.includes('選択し')"), 'Missing selection hint was not rendered')
    await evaluate(page, "window.getSelection().selectAllChildren(document.querySelector('#manual-total'))")
    await popup.send('Page.reload')
    await retry(() => evaluate(popup, 'Boolean(document.querySelector(".ai-request select"))'), 'Card approval was not rendered')
    assert.deepEqual(store.requestStatus(mismatch.requestHandle), {
      ...mismatch, status: 'FAILED', resultCode: 'PAYMENT_MISMATCH',
    })
    const rendered = await evaluate(popup, `(() => {
      const cards = [...document.querySelectorAll('.ai-request')];
      return { count: cards.length, text: cards[0]?.textContent, enabled: !cards[0]?.querySelector('.approve').disabled };
    })()`)
    assert.equal(rendered.count, 1)
    assert.equal(rendered.enabled, false)
    assert.match(rendered.text, /ブラウザーで確認したドメイン/u)
    assert.ok(rendered.text.includes(site.host))
    assert.match(rendered.text, /決済ページの表示内容.*選んだ合計表示.*19\.50 USD/u)
    assert.equal(rendered.text.includes(fields[0].value), false)
    await evaluate(popup, `(() => {
      const picker = document.querySelector('.ai-request select');
      picker.value = 'fixture-card';
      picker.dispatchEvent(new Event('change'));
      const [amount, currency] = document.querySelectorAll('.ai-request fieldset input');
      amount.value = '19.51';
      currency.value = 'USD';
      currency.dispatchEvent(new Event('input'));
      document.querySelector('.ai-request .approve').click();
    })()`)
    await retry(() => evaluate(popup, "document.querySelector('.privacy-note').textContent.includes('一致しません')"), 'Conflicting amount was not refused')
    assert.equal(await evaluate(page, "document.querySelector('[name=number]').value"), '')
    await evaluate(popup, `(() => {
      const amount = document.querySelector('.ai-request fieldset input');
      amount.value = '19.5';
      amount.dispatchEvent(new Event('input'));
      document.querySelector('.ai-request .approve').click();
    })()`)
    await retry(() => evaluate(page, `document.querySelector('[name=number]').value === ${JSON.stringify(fields[0].value)}`), 'Card was not filled')
    assert.equal(await evaluate(page, `document.querySelector('[name=code]').value`), '')
    assert.deepEqual(await retry(() => {
      const state = store.requestStatus(requested.requestHandle)
      return state.status === 'FILLED' ? state : null
    }, 'Broker did not receive the terminal outcome'), { ...requested, status: 'FILLED' })
    assert.equal(submissions, 0)
  } finally {
    for (const client of clients) client.close()
    try { await browser.shutdown() } finally { await new Promise(resolve => bridge.close(resolve)) }
  }
})
