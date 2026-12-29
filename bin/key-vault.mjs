#!/usr/bin/env node
// Load tsx from this package's node_modules, not from the shell's current folder: `node --import tsx`
// resolves tsx against the folder the person typed the command in, so it failed from C:\Users\<name>.
import { register } from 'tsx/esm/api'

register()
await import('../cli/src/main.ts')
