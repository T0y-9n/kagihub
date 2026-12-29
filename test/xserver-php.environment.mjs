import { execFile } from 'node:child_process'
import { randomBytes, randomUUID } from 'node:crypto'
import { fileURLToPath } from 'node:url'
import { freePort } from '../extension/e2e/harness.mjs'

// The real XServer API (xserver/, PHP 8 + MySQL) run on this PC inside WSL: PHP's built-in server in front of a
// fresh MariaDB database that exists only for one test. Nothing here talks to the production server.
const xserverDirectory = fileURLToPath(new URL('../xserver', import.meta.url))

function wslPath(windowsPath) {
  const match = /^([A-Za-z]):[\\/](.*)$/u.exec(windowsPath)
  if (!match) throw new Error('xserver の場所を WSL の道に直せません。')
  return `/mnt/${match[1].toLowerCase()}/${match[2].replaceAll('\\', '/')}`
}

// The script goes in on standard input; values are written into it, never echoed back.
function runInWsl(script) {
  return new Promise((resolve, reject) => {
    const child = execFile('wsl', ['-u', 'root', '--', 'bash', '-s'], { windowsHide: true, timeout: 120_000,
      env: { ...process.env, MSYS_NO_PATHCONV: '1' } }, (error, stdout, stderr) => {
      if (error) reject(new Error(`WSL の命令が失敗しました: ${String(stderr).trim().slice(-400)}`, { cause: error }))
      else resolve(String(stdout))
    })
    child.stdin.end(script)
  })
}

const shellQuote = (value) => `'${String(value).replaceAll("'", "'\\''")}'`

export async function xserverPhpAvailable() {
  try {
    await runInWsl('command -v php >/dev/null && php -m | grep -qx pdo_mysql && command -v mariadb >/dev/null')
    return true
  } catch { return false }
}

/**
 * Starts the PHP API for the given browser origins. Returns its base URL and an installer for the bootstrap package.
 * `postMaxSize` is PHP's own limit for a request body; a rented server may set it below the 32M the README asks for.
 */
export async function startXServerPhp(t, { allowedOrigins, postMaxSize = '32M' }) {
  if (!/^[0-9]+[KM]$/u.test(postMaxSize)) throw new Error('Invalid post_max_size')
  const id = randomUUID().replaceAll('-', '').slice(0, 12)
  const sourceDatabase = `kv_e2e_${id}`, restoredDatabase = `${sourceDatabase}_restore`
  const user = sourceDatabase, password = randomBytes(18).toString('base64url')
  let database = sourceDatabase
  const directory = `/tmp/kv-e2e-${id}`
  const port = await freePort()
  const config = (name) => `<?php return ${JSON.stringify({ dsn: `mysql:host=localhost;dbname=${name};charset=utf8mb4`,
    database_user: user, database_password: password, allowed_origins: allowedOrigins, base_path: '/api' })
    .replace(/^\{/u, '[').replace(/\}$/u, ']').replaceAll('":', '"=>')};\n`
  const cleanup = async () => {
    await runInWsl(`
      [ -f ${directory}/php.pid ] && kill "$(cat ${directory}/php.pid)" 2>/dev/null
      mariadb -e "DROP DATABASE IF EXISTS ${sourceDatabase}; DROP DATABASE IF EXISTS ${restoredDatabase};
        DROP USER IF EXISTS '${user}'@'localhost';"
      case ${shellQuote(directory)} in /tmp/kv-e2e-????????????) rm -rf ${shellQuote(directory)} ;; esac
    `).catch(() => undefined)
  }
  t.after(cleanup)
  await runInWsl(`set -e
    service mariadb status >/dev/null 2>&1 || service mariadb start >/dev/null
    mariadb -e "CREATE DATABASE ${database} CHARACTER SET utf8mb4; CREATE USER '${user}'@'localhost' IDENTIFIED BY ${shellQuote(password)}; GRANT ALL ON ${database}.* TO '${user}'@'localhost';"
    mkdir -p ${directory} && cp -r ${shellQuote(wslPath(xserverDirectory))}/. ${directory}/
    cat > ${directory}/config.local.php <<'KV_CONFIG'
${config(sourceDatabase)}KV_CONFIG
    chmod 600 ${directory}/config.local.php
    cd ${directory} && php bin/install.php --migrate-only >/dev/null
    setsid nohup php -d post_max_size=${postMaxSize} -S 127.0.0.1:${port} public/index.php >${directory}/php.log 2>&1 < /dev/null &
    echo $! > ${directory}/php.pid
    # Leaving before the server listens takes it down with this WSL call.
    for i in $(seq 1 100); do ss -ltn | grep -q "127.0.0.1:${port} " && exit 0; sleep 0.1; done
    exit 1
  `)
  const baseUrl = `http://127.0.0.1:${port}/api`
  for (let attempt = 0; ; attempt++) {
    try {
      const response = await fetch(`${baseUrl}/v1/health`)
      if (response.ok && (await response.json()).status === 'ok') break
    } catch { /* not listening yet */ }
    if (attempt > 50) throw new Error('PHP のサーバーが立ちませんでした。')
    await new Promise(resolve => setTimeout(resolve, 200))
  }
  return {
    baseUrl, port,
    /** Restores a compressed backup into a fresh test database and points the real API at it. */
    async restoreIntoSeparateDatabase() {
      if (database !== sourceDatabase) throw new Error('この試験の復元は既に完了しています。')
      await runInWsl(`set -euo pipefail
        cd ${directory}; umask 077
        mariadb-dump --single-transaction --quick --skip-lock-tables --hex-blob ${sourceDatabase} | gzip > restore.sql.gz
        gzip -t restore.sql.gz
        sha256sum restore.sql.gz > restore.sql.gz.sha256
        sha256sum -c restore.sql.gz.sha256
        mariadb -e "CREATE DATABASE ${restoredDatabase} CHARACTER SET utf8mb4;
          GRANT ALL ON ${restoredDatabase}.* TO '${user}'@'localhost';"
        gzip -dc restore.sql.gz | mariadb ${restoredDatabase}
        cat > restored.config.php <<'KV_CONFIG'
${config(restoredDatabase)}KV_CONFIG
        KV_CONFIG_FILE=$PWD/restored.config.php php bin/check-schema.php
        mv restored.config.php config.local.php
      `)
      database = restoredDatabase
    },
    /** Updates and checks only this test database using the production migration entry points. */
    async migrate() {
      return runInWsl(`set -e; cd ${directory}; php bin/migrate.php; php bin/check-schema.php`)
    },
    /** Runs xserver/bin/install.php with the package the Owner's vault made; the package is removed afterwards. */
    async install(setupPackage) {
      const encoded = Buffer.from(JSON.stringify(setupPackage)).toString('base64')
      const output = await runInWsl(`set -e
        umask 077; echo ${encoded} | base64 -d > ${directory}/bootstrap.json
        cd ${directory}; php bin/install.php ${directory}/bootstrap.json; rm -f ${directory}/bootstrap.json`)
      if (!output.includes('bootstrap completed exactly once')) throw new Error('管理者の初回設定が入りませんでした。')
    },
    async bindOwnerSigningKey(fingerprint) {
      if (!/^(?:[a-f0-9]{4}-){7}[a-f0-9]{4}$/iu.test(fingerprint)) throw new Error('Invalid test fingerprint')
      return runInWsl(`set -e; cd ${directory}; php bin/install.php bind-owner-signing-key --fingerprint=${fingerprint}`)
    },
    /** Calls server-only code through PHP CLI using this test database. */
    async runPhp(source, input) {
      const encoded = Buffer.from(JSON.stringify(input)).toString('base64')
      return runInWsl(`set -e; cd ${directory}; echo ${encoded} | base64 -d | php -r ${shellQuote(source)}`)
    },
    /** Runs one SQL statement on this test's own database, for states no route can make (a read-only membership). */
    async execute(statement) {
      const encoded = Buffer.from(statement).toString('base64')
      return runInWsl(`echo ${encoded} | base64 -d | mariadb ${database}`)
    },
    /** Rows the server holds, for checks that a value never reached it. */
    async databaseDump() {
      return runInWsl(`mariadb-dump --skip-comments ${database}`)
    },
  }
}
