<?php
declare(strict_types=1);

use KeyVault\XServer\Application;
use KeyVault\XServer\Config;
use KeyVault\XServer\Database;
use KeyVault\XServer\Security;

require dirname(__DIR__) . '/src/autoload.php';

function assertTrue(bool $condition, string $message): void
{
    if (!$condition) throw new RuntimeException($message);
}

function runApplicationWithSqlite(): never
{
    $configPath = getenv('KV_TEST_CONFIG_FILE');
    if (!is_string($configPath) || $configPath === '') throw new RuntimeException('KV_TEST_CONFIG_FILE is required.');
    foreach (['KV_DB_DSN', 'KV_DB_USER', 'KV_DB_PASSWORD', 'KV_ALLOWED_ORIGINS'] as $name) putenv($name);
    $config = Config::load($configPath);
    $pdo = new PDO($config->dsn, $config->databaseUser, $config->databasePassword, [
        PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
        PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
        PDO::ATTR_EMULATE_PREPARES => false,
        PDO::ATTR_STRINGIFY_FETCHES => false,
    ]);
    // Database's production constructor sets a MySQL session timezone; the real SQLite PDO is injected for this test.
    $database = (new ReflectionClass(Database::class))->newInstanceWithoutConstructor();
    $database->pdo = $pdo;
    (new Application($config, $database))->run();
}

if (PHP_SAPI === 'cli-server') runApplicationWithSqlite();

/** @return array{status:int,body:string} */
function httpRequest(string $url, string $method = 'GET', ?string $token = null): array
{
    $headers = ['Accept: application/json', 'Connection: close'];
    if ($token !== null) $headers[] = 'Authorization: Bearer ' . $token;
    $context = stream_context_create(['http' => [
        'method' => $method,
        'header' => implode("\r\n", $headers) . "\r\n",
        'ignore_errors' => true,
        'timeout' => 2,
    ]]);
    $body = @file_get_contents($url, false, $context);
    $responseHeaders = $http_response_header ?? [];
    $status = 0;
    if (isset($responseHeaders[0]) && preg_match('/\s(\d{3})\s/u', $responseHeaders[0], $match) === 1) {
        $status = (int)$match[1];
    }
    return ['status' => $status, 'body' => is_string($body) ? $body : ''];
}

function reserveLoopbackPort(): int
{
    $socket = stream_socket_server('tcp://127.0.0.1:0', $errorCode, $errorMessage);
    if ($socket === false) throw new RuntimeException("Could not reserve a loopback port: {$errorCode} {$errorMessage}");
    $address = stream_socket_get_name($socket, false);
    fclose($socket);
    if (!is_string($address) || preg_match('/:(\d+)$/u', $address, $match) !== 1) {
        throw new RuntimeException('Could not read the reserved loopback port.');
    }
    return (int)$match[1];
}

function removeTestPath(string $path): void
{
    if (is_file($path) && !unlink($path)) throw new RuntimeException("Could not remove test file: {$path}");
}

$directory = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'key-vault-xserver-mirror-' . bin2hex(random_bytes(8));
if (!mkdir($directory, 0700) && !is_dir($directory)) throw new RuntimeException('Could not create the test directory.');
$databasePath = $directory . DIRECTORY_SEPARATOR . 'vault.sqlite';
$configPath = $directory . DIRECTORY_SEPARATOR . 'config.php';
$stdoutPath = $directory . DIRECTORY_SEPARATOR . 'server.stdout.log';
$stderrPath = $directory . DIRECTORY_SEPARATOR . 'server.stderr.log';
$process = null;

try {
    $pdo = new PDO('sqlite:' . $databasePath, '', '', [
        PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
        PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
    ]);
    $pdo->exec('CREATE TABLE auth_failures (client_hash BLOB PRIMARY KEY, failure_count INTEGER NOT NULL, reset_at TEXT NOT NULL)');
    $pdo->exec('CREATE TABLE users (user_id TEXT PRIMARY KEY, organization_id TEXT NOT NULL, role TEXT NOT NULL, status TEXT NOT NULL)');
    $pdo->exec('CREATE TABLE devices (device_id TEXT PRIMARY KEY, user_id TEXT NOT NULL, token_hash BLOB NOT NULL,
        scope TEXT NOT NULL, revoked_at TEXT NULL)');

    $organizationId = Security::uuidV4();
    $userId = Security::uuidV4();
    $mirrorDeviceId = Security::uuidV4();
    $fullDeviceId = Security::uuidV4();
    $mirrorToken = Security::secret();
    $fullToken = Security::secret();
    $pdo->prepare("INSERT INTO users (user_id, organization_id, role, status) VALUES (?, ?, 'owner', 'active')")
        ->execute([$userId, $organizationId]);
    $insertDevice = $pdo->prepare('INSERT INTO devices (device_id, user_id, token_hash, scope, revoked_at) VALUES (?, ?, ?, ?, NULL)');
    $insertDevice->execute([$mirrorDeviceId, $userId, Security::tokenHash($mirrorToken), 'mirror-read']);
    $insertDevice->execute([$fullDeviceId, $userId, Security::tokenHash($fullToken), 'full']);
    $before = $pdo->query('SELECT device_id, user_id, hex(token_hash) AS token_hash, scope, revoked_at FROM devices ORDER BY device_id')
        ->fetchAll();
    $insertDevice = null;
    $pdo = null;

    $config = '<?php return ' . var_export([
        'dsn' => 'sqlite:' . $databasePath,
        'database_user' => 'sqlite',
        'database_password' => 'sqlite',
        'allowed_origins' => ['http://127.0.0.1'],
    ], true) . ';';
    if (file_put_contents($configPath, $config) === false) throw new RuntimeException('Could not write the test config.');

    $port = reserveLoopbackPort();
    $environment = getenv();
    if (!is_array($environment)) $environment = [];
    $environment['KV_TEST_CONFIG_FILE'] = $configPath;
    $process = proc_open([PHP_BINARY, '-S', "127.0.0.1:{$port}", __FILE__], [
        0 => ['pipe', 'r'],
        1 => ['file', $stdoutPath, 'ab'],
        2 => ['file', $stderrPath, 'ab'],
    ], $pipes, null, $environment);
    if (!is_resource($process)) throw new RuntimeException('Could not start the PHP test server.');
    fclose($pipes[0]);

    $baseUrl = "http://127.0.0.1:{$port}";
    $health = ['status' => 0, 'body' => ''];
    $deadline = microtime(true) + 5;
    do {
        $health = httpRequest($baseUrl . '/api/v1/health');
        if ($health['status'] === 200) break;
        usleep(50_000);
    } while (microtime(true) < $deadline);
    assertTrue($health['status'] === 200, 'The PHP test server did not become ready.');

    $response = httpRequest($baseUrl . '/api/v1/devices/' . rawurlencode($fullDeviceId) .
        '?signing_key_id=device-signing-key&minimum_epoch=2', 'DELETE', $mirrorToken);
    assertTrue($response['status'] === 403,
        "Mirror device revocation must return HTTP 403; received {$response['status']} with {$response['body']}.");
    $body = json_decode($response['body'], true, 16, JSON_THROW_ON_ERROR);
    assertTrue(($body['error']['code'] ?? null) === 'FORBIDDEN', 'Mirror device revocation must return FORBIDDEN.');

    $pdo = new PDO('sqlite:' . $databasePath, '', '', [
        PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
        PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
    ]);
    $after = $pdo->query('SELECT device_id, user_id, hex(token_hash) AS token_hash, scope, revoked_at FROM devices ORDER BY device_id')
        ->fetchAll();
    assertTrue($after === $before, 'Rejected mirror revocation must not change device rows.');
    $pdo = null;
} finally {
    if (is_resource($process)) {
        proc_terminate($process);
        $deadline = microtime(true) + 5;
        do {
            $status = proc_get_status($process);
            if (!$status['running']) break;
            usleep(50_000);
        } while (microtime(true) < $deadline);
        proc_close($process);
    }
    foreach ([$databasePath . '-wal', $databasePath . '-shm', $databasePath . '-journal', $databasePath,
        $configPath, $stdoutPath, $stderrPath] as $path) removeTestPath($path);
    if (is_dir($directory) && !rmdir($directory)) throw new RuntimeException('Could not remove the test directory.');
}

fwrite(STDOUT, "mirror_scope_authorization ok\n");
