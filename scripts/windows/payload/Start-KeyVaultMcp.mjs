import { readFileSync } from 'node:fs'
import { join, resolve, sep } from 'node:path'
import { pathToFileURL } from 'node:url'

const installRoot = resolve(process.env.LOCALAPPDATA ?? '', 'Ryuko', 'KeyVault')
const active = JSON.parse(readFileSync(join(installRoot, '.state', 'active.json'), 'utf8'))
const release = resolve(String(active.releasePath ?? ''))
if (!release.startsWith(`${installRoot}${sep}`)) throw new Error('Invalid active release path')
const { runWindowsMcp } = await import(pathToFileURL(join(release, 'broker', 'dist', 'windows-mcp-launcher.js')).href)
await runWindowsMcp(true)
