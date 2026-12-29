import assert from 'node:assert/strict'
import test from 'node:test'
import { startXServerPhp, xserverPhpAvailable } from './xserver-php.environment.mjs'

const RUN = '$input = json_decode(stream_get_contents(STDIN), true); passthru($input["command"] . " 2>&1");'
const NO_SODIUM = 'php -d disable_functions=sodium_crypto_sign_verify_detached'

test('XServer setup tools and logs say what is wrong without printing secrets', { timeout: 180_000 }, async t => {
  if (!await xserverPhpAvailable()) {
    t.skip('WSL with PHP, pdo_mysql and MariaDB is required.')
    return
  }
  const php = await startXServerPhp(t, { allowedOrigins: ['http://127.0.0.1'] })
  const run = command => php.runPhp(RUN, { command })

  await t.test('only MariaDB 10.2.3 or later is accepted', async () => {
    const reasons = JSON.parse(await php.runPhp(`require 'src/autoload.php';
      echo json_encode(array_map([KeyVault\\XServer\\Database::class, 'unsupportedVersion'], json_decode(stream_get_contents(STDIN), true)));`,
    ['8.4.3', '8.0.36-0ubuntu0.22.04.1', '10.1.48-MariaDB', '10.2.3-MariaDB', '10.11.14-MariaDB-0ubuntu0.24.04.1']))
    for (const reason of reasons.slice(0, 3)) assert.match(reason, /MariaDB 10\.2\.3 or later is required/)
    assert.deepEqual(reasons.slice(3), [null, null])
  })

  await t.test('a missing PHP extension stops the installer and the readiness check', async () => {
    assert.match(await run(`${NO_SODIUM} bin/install.php --migrate-only`), /PHP extension is required: sodium/)
    const readiness = prefix => run(`${prefix} -r '$_SERVER["REQUEST_METHOD"] = "GET";
      $_SERVER["REQUEST_URI"] = "/api/v1/readiness"; require "public/index.php";'`)
    const missing = JSON.parse(await readiness(NO_SODIUM))
    assert.equal(missing.error.code, 'INCOMPATIBLE_CLIENT')
    assert.match(missing.error.message, /sodium/)
    assert.equal(JSON.parse(await readiness('php')).status, 'ready')
  })

  await t.test('binding the Owner signing key does not run the schema', async () => {
    await php.execute('DROP TABLE use_only_credential_capsules')
    const output = await run(`php bin/install.php bind-owner-signing-key --fingerprint=${Array(8).fill('0000').join('-')}`)
    assert.match(output, /No unique active Owner signing key/)
    assert.equal((await php.execute("SHOW TABLES LIKE 'use_only_credential_capsules'")).trim(), '')
  })

  await t.test('the schema check says what is missing', async () => {
    assert.match(await run('php bin/check-schema.php'), /schema check failed.*Server schema is not ready/s)
  })

  await t.test('a refused database login shows only the error codes', async () => {
    for (const tool of ['migrate.php', 'install.php --migrate-only']) {
      const output = await run(`KV_DB_PASSWORD=not-the-password php bin/${tool}`)
      assert.match(output, /failed.*1045/s)
      assert.doesNotMatch(output, /kv_e2e_|not-the-password|Access denied/)
    }
  })

  await t.test('release verification says why it failed', async () => {
    assert.match(await run('php bin/verify-release.php missing.json api-runtime .'), /Release verification input is invalid/)
  })

  await t.test('allowed origins are the ones a browser sends', async () => {
    const reasons = JSON.parse(await php.runPhp(`require 'src/autoload.php';
      $check = new ReflectionMethod(KeyVault\\XServer\\Config::class, 'assertAllowedOrigin');
      $check->setAccessible(true);
      echo json_encode(array_map(function ($origin) use ($check) {
        try { $check->invoke(null, $origin); return null; } catch (RuntimeException $error) { return $error->getMessage(); }
      }, json_decode(stream_get_contents(STDIN), true)));`,
    ['https://vault.example.com:443', 'http://127.0.0.1:80', 'http://[::1]:5173', 'https://vault.example.com:8443']))
    for (const reason of reasons.slice(0, 2)) assert.match(reason, /canonical/)
    assert.deepEqual(reasons.slice(2), [null, null])
  })

  await t.test('bad requests from one address do not lock out a valid device there', async () => {
    const id = last => `aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa${last}`
    const token = 'k'.repeat(43)
    const now = '2026-01-01T00:00:00.000Z'
    await php.execute(`SET FOREIGN_KEY_CHECKS = 0;
      INSERT INTO organizations VALUES ('${id(1)}', 'Test', '${id(2)}', '{}', '${now}');
      INSERT INTO users VALUES ('${id(2)}', '${id(1)}', 'owner@example.com', 'Owner', 'owner', 'active', '${now}');
      INSERT INTO devices (device_id, user_id, token_hash, name, created_at)
        VALUES ('${id(3)}', '${id(2)}', UNHEX(SHA2('${token}', 256)), 'PC', '${now}');`)
    const status = async bearer => (await fetch(`${php.baseUrl}/v1/spaces`, { headers: { authorization: `Bearer ${bearer}` } })).status
    assert.equal(await status(token), 200)
    for (let attempt = 0; attempt < 20; attempt++) assert.equal(await status('x'.repeat(43)), 401)
    assert.equal(await status('x'.repeat(43)), 429)
    assert.equal(await status(token), 200)
  })

  await t.test('an unexpected failure is logged with its request ID and place, not its text', async () => {
    await php.execute('SET FOREIGN_KEY_CHECKS = 0; DROP TABLE devices')
    const response = await fetch(`${php.baseUrl}/v1/spaces`, { headers: { authorization: `Bearer ${'a'.repeat(43)}` } })
    assert.equal(response.status, 500)
    const { requestId } = (await response.json()).error
    const line = (await run('cat php.log')).split('\n').find(entry => entry.includes(requestId))
    assert.match(line, /PDOException SQLSTATE 42S02.* at Application\.php:\d+/)
    assert.doesNotMatch(line, /SELECT|kv_e2e_|doesn't exist/)

    await run(`sed -i "s/'database_password'/'database_passwort'/; s/\\"database_password\\"/\\"database_passwort\\"/" config.local.php`)
    // PHP may keep the compiled configuration file for a few seconds.
    let unconfigured = await fetch(`${php.baseUrl}/v1/health`)
    for (let attempt = 0; unconfigured.status === 200 && attempt < 50; attempt++) {
      await new Promise(resolve => setTimeout(resolve, 200))
      unconfigured = await fetch(`${php.baseUrl}/v1/health`)
    }
    assert.equal(unconfigured.status, 500)
    const failedId = (await unconfigured.json()).error.requestId
    const startup = (await run('cat php.log')).split('\n').find(entry => entry.includes(failedId))
    assert.match(startup, /RuntimeException at Config\.php:\d+/)
  })
})
