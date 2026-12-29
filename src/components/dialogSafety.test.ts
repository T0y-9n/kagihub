import { readdirSync, readFileSync } from 'node:fs'
import { describe, expect, it } from 'vitest'

// These handlers live on window or behind state, which the static renderer used here cannot reach: read the sources.
const folder = new URL('./', import.meta.url)
const read = (name: string) => readFileSync(new URL(name, folder), 'utf8')

describe('leaving a half-finished step', () => {
  it('Escape during the clear confirmation of the activity log only drops the confirmation', () => {
    expect(read('ActivityLogDialog.tsx')).toMatch(/event\.key === 'Escape'\) \{ if \(confirming\) setConfirming\(false\); else onClose\(\) \}/)
  })

  it('Escape while choosing a referenced item closes the picker before the form', () => {
    expect(read('EntryDialog.tsx')).toMatch(/if \(pickerOpen\.current\) \{ setReferencePurpose\(null\); return \}\s+closeRef\.current\(\)/)
  })

  it('every way out of the template editor goes through the unsaved-draft question', () => {
    const source = read('ItemTemplateManager.tsx')
    expect(source).not.toMatch(/onClick=\{onClose\}|onClose\?\.\(\) \}\}|onClick=\{\(\) => setDraft\((?:newTemplate|editable)/)
  })

  it('exporting without a key file says so before the typed passphrases are cleared', () => {
    const submit = read('ExportDialog.tsx').split('const submit = async')[1] ?? ''
    const check = submit.indexOf('if (!rememberedKeyFile && !browserKeyFile)')
    expect(check).toBeGreaterThan(0)
    expect(check).toBeLessThan(submit.indexOf('clearPassphrases()'))
  })

  it('going back after a staff invitation was claimed asks first', () => {
    const source = read('StaffProvisioningOnboarding.tsx')
    expect(source).not.toContain('onClick={onBack}')
    expect(source).toMatch(/if \(pending && !await confirmAction\(/)
  })
})

it('no window shows a raw error message: failureText picks what a person can read', () => {
  // ClientCertificateSection passes its messages through nativeText, which translates what Rust answers.
  // QuickAccessDialog reads the message once to recognise an answer, not to show it.
  const raw = readdirSync(folder).filter((name) => name.endsWith('.tsx') && !name.includes('.test.') && name !== 'ClientCertificateSection.tsx')
    .flatMap((name) => [...read(name).matchAll(/set(?:Error|Message)\((?:[^\n]*instanceof Error \? \w+\.message|(?:caught|error)\.message\))/g)].map(() => name))
  expect(raw).toEqual([])
})
