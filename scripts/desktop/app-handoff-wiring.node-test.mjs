import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import test from 'node:test'

test('desktop handoff pump is wired to the unlocked vault lifecycle', () => {
  const app = readFileSync(resolve(import.meta.dirname, '../../src/App.tsx'), 'utf8')

  assert.ok(/appState\s*!==?\s*'unlocked'[\s\S]*?startDesktopAppHandoffPump\(/u.test(app),
    'App.tsx must start the desktop handoff pump only in the unlocked lifecycle effect')
})

test('desktop handoff pump rechecks lock and expiry after reporting candidates', () => {
  const source = readFileSync(resolve(import.meta.dirname, '../../src/integrations/desktopAppHandoff.ts'), 'utf8')
  const report = source.indexOf("await invoke('app_handoff_report_candidates'")

  assert.notEqual(report, -1, 'the candidate report command must exist')
  assert.ok(source.slice(report).includes('canDeliverHandoff(active, handoff.expiresAt)'),
    'the pump must recheck activity and expiry after the asynchronous candidate report')
  // Later arguments (the field-reference check of 12-02) may follow the entries and the handoff.
  assert.ok(/const currentCandidates = candidatesFor\(options\.entries\(\), handoff[,)]/u.test(source.slice(report)),
    'the pump must resolve credentials again after waiting on the candidate report')
})

test('locking the vault stops the handoff pump synchronously', () => {
  const app = readFileSync(resolve(import.meta.dirname, '../../src/App.tsx'), 'utf8')
  const lockVault = app.indexOf('const lockVault = useCallback')
  // Both ways of locking (the person's and inactivity) close the window's vault through closeVaultWindow.
  const closeVault = app.indexOf('const closeVaultWindow = useCallback')
  const stopPump = app.indexOf('desktopAppHandoffPumpRef.current?.stop()', closeVault)
  const lockState = app.indexOf("setAppState('locked')", closeVault)

  assert.ok(closeVault >= 0 && stopPump > closeVault && lockState > stopPump && lockVault > lockState,
    'closeVaultWindow must stop the handoff pump before changing the visible vault state')
  assert.match(app.slice(lockVault, app.indexOf('const signingWithinDeadline', lockVault)),
    /const lockVault = [\s\S]*?closeVaultWindow\(\)[\s\S]*?const lockVaultForInactivity = [\s\S]*?closeVaultWindow\(\)/u,
    'both ways of locking must go through closeVaultWindow')
})

test('manual selection is invalidated when its credential snapshot changes', () => {
  const source = readFileSync(resolve(import.meta.dirname, '../../src/integrations/desktopAppHandoff.ts'), 'utf8')
  const select = source.search(/select: async \(handoffId, credentialId[,)]/u)

  assert.ok(select >= 0, 'the handoff pump must expose candidate selection')
  // The comparison lives in resolveHandoffSelection (also unit-tested), which selection must go through.
  assert.ok(source.slice(select).includes('resolveHandoffSelection(pending.handoff, pending.candidates, currentCandidates'),
    'selection must compare the displayed credential snapshot with the current vault value')
  const resolver = source.indexOf('export function resolveHandoffSelection(')
  assert.ok(resolver >= 0 && /^\s*if \(!sameCandidateSnapshot\(displayed, current\)\) return \{ state: 'changed' \}/mu
    .test(source.slice(resolver, source.indexOf('\n}\n', resolver))),
    'resolveHandoffSelection must refuse a selection whose displayed snapshot no longer matches')
  assert.ok(source.slice(select).includes('selectionId'),
    'selection must reject a click from an outdated candidate dialog')
})

test('closing a signature window tells the app it was declined', () => {
  const app = readFileSync(resolve(import.meta.dirname, '../../src/App.tsx'), 'utf8')
  const source = readFileSync(resolve(import.meta.dirname, '../../src/integrations/desktopAppHandoff.ts'), 'utf8')
  assert.match(app, /onDismiss=\{\(\) => \{[^}]*desktopAppHandoffPumpRef\.current\?\.decline\(/u)
  assert.match(source, /decline: [\s\S]*?invoke\('app_handoff_deny'/u)
})

test('expired selection snapshots are cleared even after the broker stops returning a request', () => {
  const source = readFileSync(resolve(import.meta.dirname, '../../src/integrations/desktopAppHandoff.ts'), 'utf8')
  const tick = source.indexOf('const tick = async')
  const sweep = source.indexOf('for (const [handoffId, selection] of pendingSelections)', tick)
  const fetchPending = source.indexOf("invoke<unknown[]>('app_handoff_pending')", tick)

  assert.ok(tick >= 0 && sweep > tick && fetchPending > sweep,
    'the pump must clear expired in-memory candidates before reading the broker queue')
})
