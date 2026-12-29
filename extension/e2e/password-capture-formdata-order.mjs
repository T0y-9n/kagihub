import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { createServer } from 'node:http'
import { readFile } from 'node:fs/promises'
import test from 'node:test'
import { evaluate, launchChromium, retry } from './harness.mjs'
import { captureTestBrowser, openTestSite } from './capture-test-site.mjs'

test('送信後のformdataリスナーが値を書き換えた場合は実送信値を使う', async t => {
  const source = await readFile(new URL('../password-capture-fields.js', import.meta.url), 'utf8')
  const generated = { initialAccount: randomUUID(), initialPassword: randomUUID(), finalAccount: randomUUID(), finalPassword: randomUUID() }
  const observations = Object.fromEntries(['mutated', 'normal'].map(mode => [mode, {
    received: false, matchesInitial: false, matchesFinal: false, reportReceived: false,
    candidateWasCaptured: false, candidateMatchesInitial: false, candidateMatchesFinal: false,
  }]))
  const server = createServer(async (request, response) => {
    if (request.method === 'GET' && request.url === '/fields.js') {
      response.writeHead(200, { 'Content-Type': 'text/javascript; charset=utf-8', 'Cache-Control': 'no-store' })
      response.end(source)
      return
    }
    if (request.method === 'POST' && request.url.startsWith('/login?mode=')) {
      const mode = new URL(request.url, 'http://localhost').searchParams.get('mode')
      let body = ''
      for await (const chunk of request) body += chunk.toString()
      const values = new URLSearchParams(body)
      const observed = observations[mode]
      observed.received = true
      observed.matchesInitial = values.get('account') === generated.initialAccount && values.get('password') === generated.initialPassword
      observed.matchesFinal = values.get('account') === generated.finalAccount && values.get('password') === generated.finalPassword
      response.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store' })
      response.end('<!doctype html><title>normal submission completed</title>')
      return
    }
    if (request.method === 'POST' && request.url.startsWith('/capture-check?mode=')) {
      const mode = new URL(request.url, 'http://localhost').searchParams.get('mode')
      let body = ''
      for await (const chunk of request) body += chunk.toString()
      const candidate = JSON.parse(body)
      const observed = observations[mode]
      observed.reportReceived = true
      observed.candidateWasCaptured = candidate?.present === true
      observed.candidateMatchesInitial = candidate?.matchesInitial === true
      observed.candidateMatchesFinal = candidate?.matchesFinal === true
      response.writeHead(204).end()
      return
    }
    response.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store' })
    const mode = new URL(request.url, 'http://localhost').searchParams.get('mode') === 'normal' ? 'normal' : 'mutated'
    response.end(`<!doctype html><title>formdata order test</title>
      <form action="/login?mode=${mode}" method="post">
        <input name="account" autocomplete="username" value="${generated.initialAccount}">
        <input name="password" type="password" autocomplete="current-password" value="${generated.initialPassword}">
        <button type="submit">送信</button>
      </form>
      <script src="/fields.js"></script>
      <script>
        document.addEventListener('submit', event => {
          if (event.target !== document.querySelector('form')) return;
          const fields = [...event.target.elements].filter(field => field instanceof HTMLInputElement);
          const details = fields.map((field, order) => ({ type: field.type, name: field.name, autocomplete: field.autocomplete,
            value: field.value, order, visible: true, disabled: field.disabled, readOnly: field.readOnly }));
          const selection = __keyVaultPasswordCaptureFields.selectPasswordSubmission(details);
          const names = [...selection.passwordIndexes.map(index => details[index].name),
            ...(selection.usernameIndex === null ? [] : [details[selection.usernameIndex].name])];
          __keyVaultPasswordCaptureFields.afterNativeFormSubmission(event, names, formData => {
            window.captured = __keyVaultPasswordCaptureFields.readSelectedPasswordSubmission(details, selection, formData);
          });
        }, true);
        const expected = ${JSON.stringify({
          initialAccount: generated.initialAccount, initialPassword: generated.initialPassword,
          finalAccount: generated.finalAccount, finalPassword: generated.finalPassword,
        })};
        window.addEventListener('beforeunload', () => {
          const candidate = window.captured;
          navigator.sendBeacon('/capture-check?mode=${mode}', JSON.stringify({
            present: Boolean(candidate),
            matchesInitial: candidate?.username === expected.initialAccount && candidate?.password === expected.initialPassword,
            matchesFinal: candidate?.username === expected.finalAccount && candidate?.password === expected.finalPassword,
          }));
        });
        const form = document.querySelector('form');
        if (${JSON.stringify(mode)} === 'mutated') {
          form.addEventListener('formdata', event => { window.formDataForLaterMutation = event.formData; }, { once: true });
          form.querySelector('button').addEventListener('click', () => {
            setTimeout(() => {
              window.formDataForLaterMutation?.set('account', ${JSON.stringify(generated.finalAccount)});
              window.formDataForLaterMutation?.set('password', ${JSON.stringify(generated.finalPassword)});
            }, 0);
          });
        }
      </script>`)
  })
  await new Promise((resolve, reject) => server.once('error', reject).listen(0, '127.0.0.1', resolve))
  const clients = []
  let browser
  t.after(async () => {
    for (const client of clients) client.close()
    if (browser) await browser.shutdown()
    await new Promise(resolve => server.close(resolve))
  })
  browser = await launchChromium({ executable: captureTestBrowser(), clients, headless: true,
    withExtension: false, profilePrefix: 'kv-formdata-order-' })
  const origin = `http://127.0.0.1:${server.address().port}`
  const { page } = await openTestSite(browser, origin, clients, 'formdata送信順序')
  await retry(() => evaluate(page, "document.readyState === 'complete' && Boolean(document.querySelector('form'))"), '試験フォームを開けませんでした。')
  const routing = await evaluate(page, `(() => {
    const form = document.querySelector('form'), submitter = form.querySelector('button')
    const originalAction = form.action
    const loopbackHttpActionRejected = !__keyVaultPasswordCaptureFields.sameOriginPost(form, submitter, location.href)
    form.action = 'https://outside.example.test/login'
    const defaultSubmitterActionIsDocument = submitter.formAction === location.href
    const externalFormActionResolved = __keyVaultPasswordCaptureFields.formSubmissionAction(form, submitter, location.href).href === form.action
    const externalFormActionRejected = !__keyVaultPasswordCaptureFields.sameOriginPost(form, submitter, location.href)
    submitter.setAttribute('formaction', 'https://site.example.test/submit')
    const explicitSameOriginActionAccepted = __keyVaultPasswordCaptureFields.sameOriginPost(form, submitter, 'https://site.example.test/current')
    form.action = originalAction
    submitter.removeAttribute('formaction')
    const actionControl = document.createElement('input'), methodControl = document.createElement('input')
    actionControl.name = 'action'; methodControl.name = 'method'; form.append(actionControl, methodControl)
    Object.getOwnPropertyDescriptor(HTMLFormElement.prototype, 'action').set.call(form, 'https://outside.example.test/login')
    Object.getOwnPropertyDescriptor(HTMLFormElement.prototype, 'method').set.call(form, 'post')
    const shadowedActionResolved = __keyVaultPasswordCaptureFields.formSubmissionAction(form, submitter,
      'https://site.example.test/current').href === 'https://outside.example.test/login'
    const shadowedExternalActionRejected = !__keyVaultPasswordCaptureFields.sameOriginPost(form, submitter,
      'https://site.example.test/current')
    Object.getOwnPropertyDescriptor(HTMLFormElement.prototype, 'action').set.call(form, 'https://site.example.test/login')
    const shadowedSameOriginActionAccepted = __keyVaultPasswordCaptureFields.sameOriginPost(form, submitter,
      'https://site.example.test/current')
    Object.getOwnPropertyDescriptor(HTMLFormElement.prototype, 'action').set.call(form, 'https://outside.example.test/login')
    submitter.setAttribute('formaction', 'https://site.example.test/submit')
    submitter.setAttribute('formmethod', 'post')
    const explicitSameOriginWithShadowedControlsAccepted = __keyVaultPasswordCaptureFields.sameOriginPost(form, submitter,
      'https://site.example.test/current')
    submitter.removeAttribute('formaction'); submitter.removeAttribute('formmethod')
    Object.getOwnPropertyDescriptor(HTMLFormElement.prototype, 'action').set.call(form, originalAction)
    Object.getOwnPropertyDescriptor(HTMLFormElement.prototype, 'method').set.call(form, 'post')
    actionControl.remove(); methodControl.remove()
    return { loopbackHttpActionRejected, defaultSubmitterActionIsDocument, externalFormActionResolved, externalFormActionRejected,
      explicitSameOriginActionAccepted, shadowedActionResolved, shadowedExternalActionRejected, shadowedSameOriginActionAccepted,
      explicitSameOriginWithShadowedControlsAccepted }
  })()`)
  assert.deepEqual(routing, {
    loopbackHttpActionRejected: true,
    defaultSubmitterActionIsDocument: true,
    externalFormActionResolved: true,
    externalFormActionRejected: true,
    explicitSameOriginActionAccepted: true,
    shadowedActionResolved: true,
    shadowedExternalActionRejected: true,
    shadowedSameOriginActionAccepted: true,
    explicitSameOriginWithShadowedControlsAccepted: true,
  }, '通常ボタンでもform.actionに指定された別サイトへの送信を正しく拒否できません。')
  async function submit(mode) {
    const box = await evaluate(page, "(() => { const r=document.querySelector('button').getBoundingClientRect(); return {x:r.x+r.width/2,y:r.y+r.height/2} })()")
    for (const type of ['mousePressed', 'mouseReleased']) {
      await page.send('Input.dispatchMouseEvent', { type, ...box, button: 'left', clickCount: 1 })
    }
    await retry(() => observations[mode].received && observations[mode].reportReceived,
      `${mode}フォームの送信と画面遷移前の候補確認が完了しませんでした。`)
    assert.equal(observations[mode].matchesInitial || observations[mode].matchesFinal, true,
      `${mode}フォームの送信値を識別できませんでした。`)
  }
  await submit('mutated')
  assert.equal(observations.mutated.candidateWasCaptured, false,
    '送信完了後に変わったFormDataから候補を作成しました。')
  await page.send('Page.navigate', { url: `${origin}/form?mode=normal` })
  await retry(() => evaluate(page, "document.readyState === 'complete' && Boolean(document.querySelector('form'))"), '通常フォームを開けませんでした。')
  await submit('normal')
  assert.equal(observations.normal.candidateWasCaptured, true, '変更のない通常フォームから候補を作成できませんでした。')
  assert.equal((observations.normal.matchesInitial && observations.normal.candidateMatchesInitial) ||
    (observations.normal.matchesFinal && observations.normal.candidateMatchesFinal), true,
  '通常フォームの候補が実送信値と一致しません。')
  assert.equal(await evaluate(page, "document.title === 'normal submission completed'"), true)
})
