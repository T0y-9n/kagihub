import assert from 'node:assert/strict'
import { execFile } from 'node:child_process'
import { createHash, randomUUID } from 'node:crypto'
import { mkdir, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { fileURLToPath } from 'node:url'
import { promisify } from 'node:util'

const root = new URL('./', import.meta.url)
const read = (name) => readFile(new URL(name, root), 'utf8')
const scriptPath = (name) => fileURLToPath(new URL(name, root))
const windowsOnly = { skip: process.platform === 'win32' ? false : 'Windows PowerShell 5.1 is required.', timeout: 60_000 }

/** Runs a script in Windows PowerShell 5.1, the version the package runs in. Find-Assignment picks one statement of a real script. */
async function runPowerShell(script, env) {
  const prelude = String.raw`$ErrorActionPreference = 'Stop'; $ProgressPreference = 'SilentlyContinue'
function Find-Assignment([string]$Pattern) {
  $tree = [Management.Automation.Language.Parser]::ParseFile($env:KV_TEST_SCRIPT, [ref]$null, [ref]$null)
  $found = @($tree.FindAll({ param($node) $node -is [Management.Automation.Language.AssignmentStatementAst] -and $node.Extent.Text -match $Pattern }, $true))
  if ($found.Count -ne 1) { throw "Expected one statement for $Pattern, found $($found.Count)" }
  $found[0]
}
`
  const { stdout } = await promisify(execFile)(join(process.env.SystemRoot, 'System32', 'WindowsPowerShell', 'v1.0', 'powershell.exe'),
    ['-NoProfile', '-NonInteractive', '-EncodedCommand', Buffer.from(prelude + script, 'utf16le').toString('base64')],
    { windowsHide: true, env: { ...process.env, ...env } })
  return stdout.trim()
}

test('both desktop installers pin the migration script before elevated execution', async () => {
  const [script, nsis, wix] = await Promise.all([
    read('../../src-tauri/windows/migrate_broker_settings.ps1'),
    read('../../src-tauri/windows/native-host-hooks.nsh'),
    read('../../src-tauri/windows/broker_settings.wxs'),
  ])
  const fingerprint = createHash('sha256').update(script.replaceAll('\r\n', '\n'))
    .digest('hex').toUpperCase()
  for (const installer of [nsis, wix]) {
    assert.match(installer, /migrate_broker_settings\.ps1/u)
    assert.ok(installer.includes(fingerprint))
  }
})

test('the NSIS installer registers the connector as a managed app and removes it on uninstall', async () => {
  const nsis = await read('../../src-tauri/windows/native-host-hooks.nsh')
  const block = (name) => nsis.slice(nsis.indexOf(`!macro ${name}`), nsis.indexOf('!macroend', nsis.indexOf(`!macro ${name}`)))
  const key = String.raw`HKLM "SOFTWARE\Ryuko\Key-Vault\ManagedApps" "code-rei-adapter-host"`
  const install = block('NSIS_HOOK_POSTINSTALL')
  assert.ok(install.includes(`WriteRegStr ${key} "$INSTDIR\\\${KEY_VAULT_ADAPTER_IMAGE}"`))
  assert.ok(install.indexOf('SetRegView 64') < install.indexOf('WriteRegStr'))
  const uninstall = block('NSIS_HOOK_PREUNINSTALL')
  assert.ok(uninstall.includes(`DeleteRegValue ${key}`))
})

test('the NSIS hooks move runtime\\node.exe aside before stopping it, restore it on failure, and leave no old name behind', async () => {
  const nsis = await read('../../src-tauri/windows/native-host-hooks.nsh')
  const block = (name) => nsis.slice(nsis.indexOf(`!macro ${name}`), nsis.indexOf('!macroend', nsis.indexOf(`!macro ${name}`)))
  assert.match(nsis, /!define KEY_VAULT_NODE_IMAGE "runtime\\node\.exe"/u)
  assert.match(nsis, /!define KEY_VAULT_NODE_BACKUP "\$\{KEY_VAULT_NODE_IMAGE\}\.nsis-old"/u)
  const preinstall = block('NSIS_HOOK_PREINSTALL')
  assert.ok(preinstall.indexOf('KEY_VAULT_WITHDRAW_IMAGES') > 0)
  assert.ok(preinstall.indexOf('KEY_VAULT_WITHDRAW_IMAGES') < preinstall.indexOf('KEY_VAULT_STOP_INSTALLED_CONNECTION_PROCESSES'))
  assert.match(block('KEY_VAULT_WITHDRAW_IMAGES'), /KEY_VAULT_NODE_IMAGE/u)
  assert.match(block('KEY_VAULT_STOP_INSTALLED_CONNECTION_PROCESSES'), /"node\.exe\.nsis-old"[\s\S]*KEY_VAULT_NODE_BACKUP/u)
  assert.match(block('NSIS_HOOK_POSTINSTALL'), /KEY_VAULT_FINISH_IMAGE_UPDATES/u)
  assert.match(block('KEY_VAULT_FINISH_IMAGE_UPDATES'), /KEY_VAULT_NODE_BACKUP/u)
  const uninstall = block('NSIS_HOOK_PREUNINSTALL')
  assert.ok(uninstall.indexOf('KEY_VAULT_STOP_INSTALLED_CONNECTION_PROCESSES') < uninstall.indexOf('KEY_VAULT_FINISH_IMAGE_UPDATES'))
  assert.match(nsis.slice(nsis.indexOf('Function .onInstFailed')), /KEY_VAULT_NODE_IMAGE[\s\S]*KEY_VAULT_NODE_BACKUP|KEY_VAULT_NODE_BACKUP[\s\S]*KEY_VAULT_NODE_IMAGE/u)
})

test('all Windows PowerShell sources keep a UTF-8 BOM for Windows PowerShell 5.1', async () => {
  const scripts = [
    'Build-KeyVaultWindowsPackage.ps1', 'Test-KeyVaultInstalledRollback.ps1',
    'Test-KeyVaultInstalledUninstall.ps1', 'Test-KeyVaultInstalledUpdate.ps1',
    'Test-PowerShell51Sources.ps1', 'Verify-KeyVaultZip.ps1',
    'payload/Common.ps1', 'payload/Copy-KeyVaultBrokerToken.ps1', 'payload/Health-KeyVault.ps1',
    'payload/Install-KeyVault.ps1', 'payload/Preflight-KeyVaultPackage.ps1',
    'payload/Start-KeyVaultBroker.ps1', 'payload/Uninstall-KeyVault.ps1',
  ]
  for (const script of scripts) {
    const bytes = await readFile(new URL(script, root))
    assert.deepEqual([...bytes.subarray(0, 3)], [0xef, 0xbb, 0xbf], `${script} must keep its UTF-8 BOM`)
  }
})

test('Windows launchers never place the broker token in arguments, logs, or shared package files', async () => {
  const [common, start, mcp, install] = await Promise.all([
    read('payload/Common.ps1'), read('payload/Start-KeyVaultBroker.ps1'), read('payload/Start-KeyVaultMcp.mjs'), read('payload/Install-KeyVault.ps1'),
  ])
  assert.match(common, /ProtectedData\]::Protect/u)
  assert.match(common, /DataProtectionScope\]::CurrentUser/u)
  assert.match(start, /\$env:KV_BROKER_TOKEN = \$token/u)
  assert.doesNotMatch(start, /ArgumentList[^\n]*TOKEN/iu)
  assert.doesNotMatch(mcp, /KV_BROKER_TOKEN|broker-token/u)
  assert.doesNotMatch(install, /Write-(?:Host|Output)[^\n]*\$token/iu)
  assert.match(common, /HKCU:/u)
})

test('package pins the public extension id and does not claim a signed distribution', async () => {
  const manifest = JSON.parse(await readFile(new URL('../../extension/manifest.json', import.meta.url), 'utf8'))
  const digest = createHash('sha256').update(Buffer.from(manifest.key, 'base64')).digest().subarray(0, 16)
  const id = [...digest].map((value) => `${String.fromCharCode(97 + (value >> 4))}${String.fromCharCode(97 + (value & 15))}`).join('')
  assert.equal(id, 'ldpehloghmdpjckjofcmliembdjnhmkb')
  const readme = await read('payload/README-PC.md')
  assert.match(readme, /署名済みCRXやEdge Store版ではなく/u)
  assert.match(readme, /秘密鍵はこのリポジトリや配布ZIPへ入れず/u)
})

test('update switches active release only after staged copy and contains rollback', async () => {
  const [install, rollbackHarness] = await Promise.all([read('payload/Install-KeyVault.ps1'), read('Test-KeyVaultInstalledRollback.ps1')])
  assert.ok(install.indexOf('Move-Item -LiteralPath $temporaryRelease') < install.indexOf('Move-Item -LiteralPath $activeTemporary'))
  assert.match(install, /if \(\$previousActive\)/u)
  assert.match(install, /Test-KeyVaultHealth -Quiet/u)
  assert.match(rollbackHarness, /\[Array\]::Sort\(\$identities, \[StringComparer\]::Ordinal\)/u)
})

test('preflight requires external expected identity and the current security-floor runtime', async () => {
  const preflight = await read('payload/Preflight-KeyVaultPackage.ps1')
  assert.match(preflight, /Test-KeyVaultPackageManifest/u)
  assert.match(preflight, /ExpectedPackageId/u)
  assert.match(preflight, /ExpectedZipSha256/u)
  assert.match(preflight, /v24\.19\.0/u)
  assert.match(preflight, /KeyVaultExtensionId/u)
  assert.match(preflight, /127\.0\.0\.1', 7341/u)
  assert.match(preflight, /別のprocessが使用/u)
})

test('Windows MCP launcher decrypts through a captured pipe and never passes the token as an argument', async () => {
  const launcher = await readFile(new URL('../../broker/src/windows-mcp-launcher.ts', import.meta.url), 'utf8')
  assert.match(launcher, /-EncodedCommand/u)
  assert.match(launcher, /encoding: 'buffer'/u)
  assert.match(launcher, /process\.env\.KV_BROKER_TOKEN = await loadCurrentUserToken/u)
  assert.doesNotMatch(launcher, /execFileAsync\([^\n]+token/iu)
})

test('MCP bootstrap does not orphan a child process and uninstall cleanup is install-root plus current-user bound', async () => {
  const [bootstrap, common] = await Promise.all([read('payload/Start-KeyVaultMcp.mjs'), read('payload/Common.ps1')])
  assert.doesNotMatch(bootstrap, /\bspawn\s*\(/u)
  assert.match(bootstrap, /await import\(/u)
  assert.match(common, /ExecutablePath/u)
  assert.match(common, /mcp-node\.exe/u)
  assert.match(common, /Test-KeyVaultExactCommandArgument/u)
  assert.match(common, /Invoke-CimMethod[^\n]+GetOwner/u)
  assert.match(common, /\$owner\.User -ne \$current\[-1\]/u)
})

test('install is mutexed, verifies staged and existing releases, rolls back root control files, and health-binds identity', async () => {
  const [install, common, start] = await Promise.all([read('payload/Install-KeyVault.ps1'), read('payload/Common.ps1'), read('payload/Start-KeyVaultBroker.ps1')])
  assert.match(install, /Threading\.Mutex/u)
  assert.ok((install.match(/Test-KeyVaultPackageManifest -PackageRoot \$releasePath/gu) ?? []).length >= 2)
  assert.match(install, /root-backup-/u)
  assert.match(install, /previousActive/u)
  assert.match(install, /Final active release health verification failed/u)
  assert.match(common, /calculatedId -ne \$manifest\.packageId/u)
  assert.match(common, /\[Array\]::Sort\(\$identities, \[StringComparer\]::Ordinal\)/u)
  assert.match(start, /KV_BROKER_PACKAGE_ID/u)
  assert.match(start, /--report-exclude-env/u)
})

test('build uses only pinned Node npm in a clean temporary broker tree', async () => {
  const build = await read('Build-KeyVaultWindowsPackage.ps1')
  assert.match(build, /24\.19\.0/u)
  assert.match(build, /57f71ab3652e797d84acddc79c81cc9ff1c6ddb2a1974cdb83f00fee9bff4c73/u)
  assert.match(build, /\$pinnedNpm ci --ignore-scripts --prefix \$brokerBuild/u)
  assert.doesNotMatch(build, /& npm\.cmd/u)
  assert.match(build, /WindowsPackageBuild\.v1/u)
  assert.match(build, /\$buildMutex\.WaitOne/u)
  assert.ok((build.match(/\[Array\]::Sort\([^\n]+\[StringComparer\]::Ordinal\)/gu) ?? []).length >= 2)
  assert.match(build, /cargo\.exe[\s\S]*build[\s\S]*--locked[\s\S]*--release[\s\S]*--bin[\s\S]*key-vault-atomic-replace/u)
  assert.match(build, /key-vault-atomic-replace\.exe/u)
})

test('launcher injects only the manifest-verified absolute atomic helper and its full hash', async () => {
  const [common, start] = await Promise.all([read('payload/Common.ps1'), read('payload/Start-KeyVaultBroker.ps1')])
  assert.match(common, /function Get-KeyVaultAtomicReplaceHelper/u)
  assert.match(common, /Test-KeyVaultPackageManifest/u)
  assert.match(common, /key-vault-atomic-replace\.exe/u)
  assert.match(common, /ReparsePoint/u)
  assert.match(start, /KV_BROKER_ATOMIC_REPLACE_PATH/u)
  assert.match(start, /KV_BROKER_ATOMIC_REPLACE_SHA256/u)
  assert.doesNotMatch(start, /(?:Get-Command|where\.exe)[^\n]*key-vault-atomic-replace/iu)
  assert.ok(start.indexOf('Get-KeyVaultAtomicReplaceHelper') < start.indexOf('$env:KV_BROKER_ATOMIC_REPLACE_PATH'))
})

test('Windows helper uses atomic write-through APIs and rejects unsafe path classes', async () => {
  const helper = await readFile(new URL('../../src-tauri/src/bin/key-vault-atomic-replace.rs', import.meta.url), 'utf8')
  assert.match(helper, /ReplaceFileW/u)
  assert.match(helper, /REPLACEFILE_WRITE_THROUGH/u)
  assert.match(helper, /MoveFileExW/u)
  assert.match(helper, /MOVEFILE_WRITE_THROUGH/u)
  assert.match(helper, /symlink and reparse paths are forbidden/u)
  assert.match(helper, /direct children of the same state root/u)
  assert.doesNotMatch(helper, /powershell|cmd\.exe|Move-Item/iu)
})

test('external ZIP verification is serialized and publishes only a fully verified directory', async () => {
  const verify = await read('Verify-KeyVaultZip.ps1')
  assert.match(verify, /WindowsPackageVerify\.v1/u)
  assert.match(verify, /\.extract-/u)
  assert.ok(verify.indexOf('Preflight-KeyVaultPackage.ps1') < verify.indexOf('Move-Item -LiteralPath $staging -Destination $output'))
  assert.match(verify, /FileShare\]::Read/u)
})

test('Windows extension package includes every manifest, page, injected-script, and module dependency', windowsOnly, async () => {
  const listed = await runPowerShell(String.raw`$assignment = Find-Assignment '^\$extensionFiles\s*='
$workspace = $env:KV_TEST_WORKSPACE; $extensionRoot = Join-Path $workspace 'extension'; $pinnedNode = $env:KV_TEST_NODE
. ([scriptblock]::Create($assignment.Extent.Text))
$extensionFiles`, {
    KV_TEST_SCRIPT: scriptPath('Build-KeyVaultWindowsPackage.ps1'), KV_TEST_WORKSPACE: scriptPath('../../'), KV_TEST_NODE: process.execPath,
  })
  const included = new Set(listed.split(/\r?\n/u))
  const extensionRoot = new URL('../../extension/', import.meta.url)
  const manifest = JSON.parse(await readFile(new URL('manifest.json', extensionRoot), 'utf8'))
  // content_scripts are injected by the browser itself; a missing one makes Edge refuse the whole extension.
  const pending = ['background.js', 'content.js', 'options.html', 'popup.html',
    ...Object.values(manifest.icons), ...Object.values(manifest.action.default_icon),
    ...manifest.content_scripts.flatMap(script => [...(script.js ?? []), ...(script.css ?? [])])]
  const visited = new Set()
  while (pending.length) {
    const file = pending.pop()
    if (visited.has(file)) continue
    visited.add(file)
    assert.ok(included.has(file), `extension package omits ${file}`)
    const source = await readFile(new URL(file, extensionRoot), 'utf8')
    const directory = file.includes('/') ? file.slice(0, file.lastIndexOf('/') + 1) : ''
    for (const [, reference] of source.matchAll(/(?:\bfrom\s*|\bimport\s*\(?\s*)['"](\.[^'"]+)['"]/gu)) {
      pending.push(new URL(reference, new URL(directory, extensionRoot)).pathname.split('/extension/')[1])
    }
    for (const [, reference] of source.matchAll(/\b(?:src|href)=["']([^"']+)["']/gu)) {
      if (!/^[a-z]+:/iu.test(reference) && !reference.startsWith('#')) pending.push(new URL(reference, new URL(directory, extensionRoot)).pathname.split('/extension/')[1])
    }
    for (const [, files] of source.matchAll(/\bfiles\s*:\s*\[([^\]]*)\]/gu)) {
      for (const [, reference] of files.matchAll(/["']([^"']+\.js)["']/gu)) pending.push(reference)
    }
    for (const [, reference] of source.matchAll(/\bgetURL\(['"]([^'"?#]+\.[a-z]+)/gu)) pending.push(reference)
  }
})

for (const [script, variable] of [
  ['payload/Install-KeyVault.ps1', 'mutex'],
  ['Build-KeyVaultWindowsPackage.ps1', 'buildMutex'],
  ['Verify-KeyVaultZip.ps1', 'verifyMutex'],
]) {
  test(`${script} goes on after an earlier run died while it held the lock`, windowsOnly, async () => {
    const answer = await runPowerShell(String.raw`$assignment = Find-Assignment '^\$\w+\s*=\s*\$\w+\.WaitOne\('
# Run the wait together with its own catch when it has one, as the script does.
$statement = $assignment; $block = $assignment.Parent
if ($block.Parent -is [Management.Automation.Language.TryStatementAst] -and $block.Statements.Count -eq 1) { $statement = $block.Parent }
$lock = [Threading.Mutex]::new($false, $env:KV_TEST_MUTEX)
& "$PSHOME\powershell.exe" -NoProfile -NonInteractive -Command '[void][Threading.Mutex]::OpenExisting($env:KV_TEST_MUTEX).WaitOne(); [Environment]::Exit(0)'
Set-Variable -Name $env:KV_TEST_VARIABLE -Value $lock
. ([scriptblock]::Create($statement.Extent.Text))
"locked=$(Get-Variable -Name $assignment.Left.VariablePath.UserPath -ValueOnly)"
$lock.ReleaseMutex(); $lock.Dispose()`, {
      KV_TEST_SCRIPT: scriptPath(script), KV_TEST_VARIABLE: variable, KV_TEST_MUTEX: String.raw`Local\kv-test-${randomUUID()}`,
    })
    assert.equal(answer, 'locked=True')
  })
}

test('sign-in starts Windows PowerShell by its full path, in no more characters than before', windowsOnly, async () => {
  const release = await mkdtemp(join(tmpdir(), 'kv launcher '))
  try {
    await mkdir(join(release, 'windows'))
    // The parameters of the real script, with a body that only shows it was reached.
    const parameters = /param\([^\n]+\)/u.exec(await read('payload/Start-KeyVaultBroker.ps1'))[0].trim()
    await writeFile(join(release, 'windows', 'Start-KeyVaultBroker.ps1'),
      `${parameters}\n[IO.File]::WriteAllText("$PSScriptRoot/reached.txt", "$ShowRecovery $PSHOME")\n`)
    const launcher = await runPowerShell(String.raw`$assignment = Find-Assignment '^\$launcher\s*='
$releasePath = $env:KV_TEST_RELEASE
. ([scriptblock]::Create($assignment.Extent.Text))
$launcher`, { KV_TEST_SCRIPT: scriptPath('payload/Install-KeyVault.ps1'), KV_TEST_RELEASE: release })
    const powershell = join(process.env.SystemRoot, 'System32', 'WindowsPowerShell', 'v1.0', 'powershell.exe')
    assert.ok(launcher.toLowerCase().startsWith(`"${powershell}" `.toLowerCase()), launcher)
    // Windows documents 260 characters for a Run value, and the installed release path takes about 150 of them.
    // The line with the bare name used 141 besides the release folder.
    assert.ok(launcher.length - release.length <= 141, `${launcher.length - release.length} characters besides the release folder`)
    await promisify(execFile)(join(process.env.SystemRoot, 'System32', 'cmd.exe'), ['/d', '/s', '/c', `"${launcher}"`],
      { windowsHide: true, windowsVerbatimArguments: true })
    assert.match(await readFile(join(release, 'windows', 'reached.txt'), 'utf8'), /^True .*\\System32\\WindowsPowerShell\\v1\.0$/iu)
  } finally {
    await rm(release, { recursive: true, force: true })
  }
})

test('the installer shows KagiHub but keeps the folder and keys an earlier version was installed under', async () => {
  const nsis = await read('../../src-tauri/windows/installer.nsi')
  const has = (text) => assert.ok(nsis.includes(text), text)
  has('!define DISPLAYNAME "KagiHub"')
  has('Name "${DISPLAYNAME}"')
  has('"DisplayName" "${DISPLAYNAME}"')
  has('CurrentVersion\\Uninstall\\${PRODUCTNAME}"')
  has('!define MANUPRODUCTKEY "${MANUKEY}\\${PRODUCTNAME}"')
  has('"$PROGRAMFILES64\\${PRODUCTNAME}"')
  assert.ok(!nsis.includes('$PROGRAMFILES64\\${DISPLAYNAME}'))
  // Shortcuts of earlier versions are renamed on update and removed on uninstall.
  for (const macro of ['MoveEarlierShortcut', 'DeleteEarlierShortcut']) {
    for (const folder of ['$SMPROGRAMS', '$DESKTOP']) has(`!insertmacro ${macro} "${folder}"`)
  }
  const config = JSON.parse(await read('../../src-tauri/tauri.conf.json'))
  assert.equal(config.productName, 'Key-Vault')
  assert.equal(config.identifier, 'com.ryuko.keyvault')
  assert.equal(config.bundle.windows.nsis.template, 'windows/installer.nsi')
})
