// The setup ships kv (C:\Program Files\Key-Vault\cli\kv.cmd) so the user types it without a developer
// checkout. These tests build the real CLI source into a temporary folder and run it with real node.
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { test } from 'node:test'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { bundleCli, bundleDedicatedCli } from './cli-runtime.mjs'

const appRoot = resolve(dirname(fileURLToPath(import.meta.url)), '..', '..')

test('kv is one file that runs with node alone and answers with its usage', async () => {
  const target = mkdtempSync(join(tmpdir(), 'kv-cli-runtime-'))
  try {
    await bundleCli(appRoot, target)
    assert.deepEqual(readdirSync(target).sort(), ['kv.cmd', 'kv.mjs'])
    // No import is left for node_modules: the install folder has none next to the CLI.
    assert.doesNotMatch(readFileSync(join(target, 'kv.mjs'), 'utf8'), /from ["'](?!node:)[^."'][^"']*["']/)
    // Without a command kv answers with its usage on stderr and exit 1; a missing module would crash instead.
    const run = spawnSync(process.execPath, [join(target, 'kv.mjs')], { cwd: tmpdir(), encoding: 'utf8' })
    assert.equal(run.status, 1, run.stderr)
    assert.equal(run.stdout, '')
    assert.match(run.stderr, /^Usage: kv <status\|list\|get>/)
    // The version is built in: package.json is not in the install folder.
    const version = spawnSync(process.execPath, [join(target, 'kv.mjs'), '--version'], { cwd: tmpdir(), encoding: 'utf8' })
    assert.equal(version.stdout.trim(), JSON.parse(readFileSync(join(appRoot, 'package.json'), 'utf8')).version)
    assert.equal(version.status, 0, version.stderr)
  } finally {
    rmSync(target, { recursive: true, force: true })
  }
})

test('kv.cmd invokes the packaged launcher and passes every argument', async () => {
  const target = mkdtempSync(join(tmpdir(), 'kv-cli-runtime-'))
  try {
    await bundleCli(appRoot, target)
    const cmd = readFileSync(join(target, 'kv.cmd'), 'utf8')
    assert.equal(cmd, '@"%~dp0key-vault-cli.exe" %*\r\n')
  } finally {
    rmSync(target, { recursive: true, force: true })
  }
})

test('the Windows CLI engine contains its runtime and runs without the legacy files', { skip: process.platform !== 'win32' }, async () => {
  const target = mkdtempSync(join(tmpdir(), 'kv-cli-executable-'))
  try {
    const executable = await bundleDedicatedCli(appRoot, target, process.execPath)
    assert.deepEqual(readdirSync(target), ['key-vault-cli-engine.exe'])
    // Node stores the name of the main script in the executable: it must not be the folder of the PC that built it.
    const shipped = readFileSync(executable)
    for (const encoding of ['utf8', 'utf16le']) assert.equal(shipped.includes(Buffer.from(target, encoding)), false)
    const run = spawnSync(executable, [], { cwd: target, encoding: 'utf8' })
    assert.equal(run.status, 1, run.stderr || String(run.error))
    assert.match(run.stderr, /^Usage: kv <status\|list\|get>/)
    const fixture = join(target, 'startup probe.cjs')
    writeFileSync(fixture, '// Deliberately empty startup probe.\n')
    const powershell = join(process.env.SystemRoot, 'System32', 'WindowsPowerShell', 'v1.0', 'powershell.exe')
    const holdFixture = [
      '$ErrorActionPreference = "Stop"',
      '$lock = [IO.File]::Open($env:KV_CLI_TEST_FIXTURE, "Open", "Read", "None")',
      'try {',
      '  $readBlocked = $false',
      '  try { [void][IO.File]::ReadAllText($env:KV_CLI_TEST_FIXTURE) } catch [IO.IOException] { $readBlocked = $true }',
      '  if (-not $readBlocked) { throw "Fixture must deny reads while the CLI is running" }',
      '  $start = [Diagnostics.ProcessStartInfo]::new($env:KV_CLI_TEST_EXE)',
      '  $start.UseShellExecute = $false',
      '  $start.RedirectStandardOutput = $true',
      '  $start.RedirectStandardError = $true',
      '  $child = [Diagnostics.Process]::Start($start)',
      '  $stdout = $child.StandardOutput.ReadToEndAsync()',
      '  $stderr = $child.StandardError.ReadToEndAsync()',
      '  $child.WaitForExit()',
      '  [Console]::Out.Write($stdout.Result)',
      '  [Console]::Error.Write($stderr.Result)',
      '  exit $child.ExitCode',
      '} finally { $lock.Dispose() }',
    ].join("\n")
    const modulePath = fixture.replaceAll('\\', '/')
    for (const options of ['--require="' + modulePath + '"', '--import=' + pathToFileURL(fixture).href, '--inspect=0']) {
      const hardened = spawnSync(powershell, ['-NoProfile', '-NonInteractive', '-Command', holdFixture], {
        cwd: target,
        encoding: 'utf8',
        timeout: 15_000,
        env: {
          ...process.env,
          NODE_OPTIONS: options,
          KV_CLI_TEST_EXE: executable,
          KV_CLI_TEST_FIXTURE: fixture,
        },
      })
      assert.equal(hardened.status, run.status, hardened.stderr || String(hardened.error))
      assert.equal(hardened.stderr, run.stderr)
      assert.equal(hardened.stdout, run.stdout)
    }
  } finally {
    rmSync(target, { recursive: true, force: true })
  }
})
