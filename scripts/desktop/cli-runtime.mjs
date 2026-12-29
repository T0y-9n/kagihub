// Bundle the CLI with its runtime for Windows. Keep kv.mjs for the shared Node
// compatibility path. kv.cmd always invokes the verified launcher.
import { execFileSync } from 'node:child_process'
import { copyFileSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { join, resolve } from 'node:path'
import postject from 'postject'
import { build } from 'esbuild'

export const KV_CMD = '@"%~dp0key-vault-cli.exe" %*\r\n'

export async function bundleCli(appRoot, target) {
  mkdirSync(target, { recursive: true })
  await build({
    entryPoints: [join(appRoot, 'cli', 'src', 'main.ts')],
    outfile: join(target, 'kv.mjs'),
    bundle: true,
    platform: 'node',
    format: 'esm',
    target: 'node22',
    logLevel: 'warning',
  })
  writeFileSync(join(target, 'kv.cmd'), KV_CMD)
}

export async function bundleDedicatedCli(appRoot, target, nodeExecutable) {
  mkdirSync(target, { recursive: true })
  const work = mkdtempSync(join(resolve(target), 'sea-'))
  const executable = join(target, 'key-vault-cli-engine.exe')
  try {
    const script = join(work, 'cli.cjs')
    const blob = join(work, 'cli.blob')
    await build({
      entryPoints: [join(appRoot, 'cli', 'src', 'main.ts')],
      outfile: script,
      bundle: true,
      platform: 'node',
      format: 'cjs',
      target: 'node22',
      logLevel: 'warning',
    })
    // Names only, run from the work folder: node writes `main` as given into the executable that ships.
    writeFileSync(join(work, 'sea.json'), JSON.stringify({
      main: 'cli.cjs',
      output: 'cli.blob',
      disableExperimentalSEAWarning: true,
      execArgvExtension: 'none',
    }))
    execFileSync(nodeExecutable, ['--experimental-sea-config=sea.json'], { cwd: work, stdio: ['ignore', 'ignore', 'inherit'] })
    copyFileSync(nodeExecutable, executable)
    await postject.inject(executable, 'NODE_SEA_BLOB', readFileSync(blob), {
      sentinelFuse: 'NODE_SEA_FUSE_fce680ab2cc467b6e072b8b5df1996b2',
    })
    return executable
  } catch (error) {
    rmSync(executable, { force: true })
    throw error
  } finally {
    rmSync(work, { recursive: true, force: true })
  }
}
