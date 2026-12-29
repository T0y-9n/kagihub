<?php
declare(strict_types=1);

/*
 * Two full devices of one user each register their own Code:Rei signing key against a real MariaDB/MySQL.
 *
 * 2026-12-03 21:31: the user connected the web vault as a second device ("browser") and its signing-key
 * registration was refused with 409. The server compared the new device's unlock epoch (1) with one minimum
 * shared by the whole user (140, raised by the desktop), so a second device could never register.
 * The minimum now belongs to each device; revocation of devices and keys must keep working exactly as before.
 *
 * Run (the database must be an empty, disposable one whose name ends in "_test"; every table in it is dropped):
 *   KV_TEST_MYSQL_DSN='mysql:host=localhost;dbname=kv_signing_test;charset=utf8mb4' \
 *   KV_TEST_MYSQL_USER=... KV_TEST_MYSQL_PASSWORD=... php xserver/tests/signing_multi_device.php
 */

use KeyVault\XServer\Security;

require dirname(__DIR__) . '/src/autoload.php';

function check(bool $condition, string $message): void
{
    if (!$condition) throw new RuntimeException($message);
    fwrite(STDOUT, "ok - {$message}\n");
}

function requiredEnvironment(string $name): string
{
    $value = getenv($name);
    if (!is_string($value) || $value === '') throw new RuntimeException("{$name} is required.");
    return $value;
}

/** @return array{status:int,json:mixed,body:string} */
function request(string $url, string $method, string $token, ?array $body = null, ?int $ifMatch = null): array
{
    $headers = ['Accept: application/json', 'Connection: close', 'Authorization: Bearer ' . $token];
    if ($ifMatch !== null) $headers[] = 'If-Match: "' . $ifMatch . '"';
    $content = '';
    if ($body !== null) {
        $headers[] = 'Content-Type: application/json';
        $content = json_encode($body, JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR);
    }
    $context = stream_context_create(['http' => ['method' => $method, 'header' => implode("\r\n", $headers) . "\r\n",
        'content' => $content, 'ignore_errors' => true, 'timeout' => 10]]);
    $raw = @file_get_contents($url, false, $context);
    $status = 0;
    if (isset($http_response_header[0]) && preg_match('/\s(\d{3})\s/u', $http_response_header[0], $match) === 1) {
        $status = (int)$match[1];
    }
    $raw = is_string($raw) ? $raw : '';
    return ['status' => $status, 'json' => json_decode($raw, true), 'body' => $raw];
}

function base64Url(string $bytes): string
{
    return rtrim(strtr(base64_encode($bytes), '+/', '-_'), '=');
}

/** @return array<string,mixed> */
function signingKeyBody(string $signingKeyId, int $generation, string $publicKey, int $minimumEpoch): array
{
    return ['operation_id' => Security::uuidV4(), 'signing_key_id' => $signingKeyId, 'key_generation' => $generation,
        'algorithm' => 'Ed25519', 'public_key_base64url' => $publicKey, 'minimum_unlock_epoch' => $minimumEpoch];
}

function reserveLoopbackPort(): int
{
    $socket = stream_socket_server('tcp://127.0.0.1:0', $errorCode, $errorMessage);
    if ($socket === false) throw new RuntimeException("Could not reserve a loopback port: {$errorMessage}");
    $address = (string)stream_socket_get_name($socket, false);
    fclose($socket);
    return (int)substr($address, strrpos($address, ':') + 1);
}

$dsn = requiredEnvironment('KV_TEST_MYSQL_DSN');
$user = requiredEnvironment('KV_TEST_MYSQL_USER');
$password = requiredEnvironment('KV_TEST_MYSQL_PASSWORD');
$root = dirname(__DIR__);
$directory = sys_get_temp_dir() . '/key-vault-signing-multi-' . bin2hex(random_bytes(6));
if (!mkdir($directory, 0700)) throw new RuntimeException('Could not create the test directory.');
$process = null;

try {
    $pdo = new PDO($dsn, $user, $password, [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
        PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC]);
    $database = (string)$pdo->query('SELECT DATABASE()')->fetchColumn();
    if (!str_ends_with($database, '_test')) throw new RuntimeException('Refusing to drop tables outside a *_test database.');
    $pdo->exec('SET FOREIGN_KEY_CHECKS = 0');
    foreach ($pdo->query('SHOW TABLES')->fetchAll(PDO::FETCH_COLUMN) as $table) $pdo->exec("DROP TABLE `{$table}`");
    $pdo->exec('SET FOREIGN_KEY_CHECKS = 1');

    $configPath = $directory . '/config.php';
    file_put_contents($configPath, '<?php return ' . var_export(['dsn' => $dsn, 'database_user' => $user,
        'database_password' => $password, 'allowed_origins' => ['http://127.0.0.1']], true) . ';');
    $organizationId = Security::uuidV4();
    $ownerUserId = Security::uuidV4();
    $desktopId = Security::uuidV4();
    $browserId = Security::uuidV4();
    $desktopToken = base64Url(random_bytes(32));
    $browserToken = base64Url(random_bytes(32));
    $bootstrapPath = $directory . '/bootstrap.json';
    file_put_contents($bootstrapPath, json_encode(['format' => 'key-vault-xserver-bootstrap', 'version' => 1,
        'bootstrap' => ['organizationId' => $organizationId, 'ownerUserId' => $ownerUserId, 'ownerDeviceId' => $desktopId,
            'organizationName' => 'Signing test', 'ownerEmail' => 'owner@example.test', 'ownerDisplayName' => 'Owner',
            'ownerDeviceName' => 'Desktop', 'ownerDeviceToken' => $desktopToken,
            'encryptedManagementKey' => ['test' => 'not-a-real-key']]], JSON_THROW_ON_ERROR));
    $environment = getenv();
    $environment['KV_CONFIG_FILE'] = $configPath;
    foreach (["{$root}/bin/install.php {$bootstrapPath}", "{$root}/bin/migrate.php"] as $command) {
        $run = proc_open(array_merge([PHP_BINARY], explode(' ', $command)), [1 => ['pipe', 'w'], 2 => ['pipe', 'w']],
            $pipes, null, $environment);
        $output = stream_get_contents($pipes[1]) . stream_get_contents($pipes[2]);
        if (proc_close($run) !== 0) throw new RuntimeException("Setup failed ({$command}): {$output}");
    }
    // The paired browser row is what completeDevicePairing inserts; the pairing transfer itself is covered elsewhere.
    $pdo->prepare("INSERT INTO devices (device_id, user_id, token_hash, name, client_type, created_at)
        VALUES (?, ?, ?, 'Browser', 'browser', ?)")->execute([$browserId, $ownerUserId, Security::tokenHash($browserToken),
        gmdate('Y-m-d\TH:i:s.000\Z')]);

    $port = reserveLoopbackPort();
    $process = proc_open([PHP_BINARY, '-S', "127.0.0.1:{$port}", "{$root}/public/index.php"],
        [0 => ['pipe', 'r'], 1 => ['file', $directory . '/server.log', 'ab'], 2 => ['file', $directory . '/server.log', 'ab']],
        $pipes, null, $environment);
    $base = "http://127.0.0.1:{$port}/api/v1";
    $deadline = microtime(true) + 5;
    do { $health = request("{$base}/health", 'GET', $desktopToken); if ($health['status'] === 200) break; usleep(50_000); }
    while (microtime(true) < $deadline);
    check($health['status'] === 200, 'the PHP server answers on a real MariaDB');

    $desktopKey = base64Url(random_bytes(32));
    $put = request("{$base}/devices/{$desktopId}/signing-key", 'PUT', $desktopToken,
        signingKeyBody('desktop-key-1', 1, $desktopKey, 5), 0);
    check($put['status'] === 200, "the desktop registers its first signing key ({$put['status']} {$put['body']})");
    $put = request("{$base}/devices/{$desktopId}/signing-key", 'PUT', $desktopToken,
        signingKeyBody('desktop-key-1', 1, $desktopKey, 140), 1);
    check($put['status'] === 200, "the desktop raises its own minimum unlock epoch to 140 ({$put['status']} {$put['body']})");

    $browserKey = base64Url(random_bytes(32));
    $stale = request("{$base}/devices/{$browserId}/signing-key", 'PUT', $browserToken,
        signingKeyBody('browser-key-1', 1, $browserKey, 1), 0);
    check($stale['status'] === 409 && ($stale['json']['error']['currentRevision'] ?? null) === 2,
        "a stale registry revision is still refused and the current revision is returned ({$stale['status']} {$stale['body']})");
    $put = request("{$base}/devices/{$browserId}/signing-key", 'PUT', $browserToken,
        signingKeyBody('browser-key-1', 1, $browserKey, 1), 2);
    check($put['status'] === 200, "a second device registers its own key with its own unlock epoch ({$put['status']} {$put['body']})");

    $browserState = request("{$base}/devices/signing-state", 'GET', $browserToken);
    check($browserState['status'] === 200 && $browserState['json']['minimum_unlock_epoch'] === 1,
        "the browser's signing state carries the browser's own minimum ({$browserState['body']})");
    $desktopState = request("{$base}/devices/signing-state", 'GET', $desktopToken);
    check($desktopState['status'] === 200 && $desktopState['json']['minimum_unlock_epoch'] === 140 &&
        $desktopState['json']['active_signing_key']['signing_key_id'] === 'desktop-key-1',
        "the desktop keeps its key and its minimum of 140 ({$desktopState['body']})");
    $stored = $pdo->query('SELECT minimum_epoch FROM user_revocation_state')->fetchColumn();
    check((int)$stored === 140, 'the user-wide high-water minimum does not move backwards');

    $revision = (int)$desktopState['json']['revision'];
    $older = request("{$base}/devices/{$browserId}/signing-key", 'PUT', $browserToken,
        signingKeyBody('browser-key-1', 1, $browserKey, 1), $revision);
    check($older['status'] === 409, "the same or an older unlock epoch for the browser key is refused ({$older['status']})");
    $rotateBelow = request("{$base}/devices/{$desktopId}/signing-key", 'PUT', $desktopToken,
        signingKeyBody('desktop-key-2', 2, base64Url(random_bytes(32)), 139), $revision);
    check($rotateBelow['status'] === 409, "a desktop rotation below the desktop's own minimum is refused ({$rotateBelow['status']})");

    $rotate = request("{$base}/devices/{$desktopId}/signing-key", 'PUT', $desktopToken,
        signingKeyBody('desktop-key-2', 2, base64Url(random_bytes(32)), 141), $revision);
    check($rotate['status'] === 200, "the desktop rotates its key ({$rotate['status']} {$rotate['body']})");
    $revision++;
    $reuse = request("{$base}/devices/{$desktopId}/signing-key", 'PUT', $desktopToken,
        signingKeyBody('desktop-key-1', 3, $desktopKey, 142), $revision);
    check($reuse['status'] === 409, "the revoked desktop key cannot be registered again ({$reuse['status']})");
    $desktopState = request("{$base}/devices/signing-state", 'GET', $desktopToken);
    check(in_array('desktop-key-1', $desktopState['json']['revoked_signing_key_ids'] ?? [], true),
        'the rotated-out key is listed as revoked');

    $revoke = request("{$base}/devices/{$browserId}", 'DELETE', $desktopToken);
    check($revoke['status'] === 204, "the owner revokes the browser device ({$revoke['status']} {$revoke['body']})");
    $afterRevoke = request("{$base}/devices/{$browserId}/signing-key", 'PUT', $browserToken,
        signingKeyBody('browser-key-1', 1, $browserKey, 2), $revision + 1);
    check($afterRevoke['status'] === 401 || $afterRevoke['status'] === 403,
        "the revoked browser can no longer register a signing key ({$afterRevoke['status']})");
    $desktopState = request("{$base}/devices/signing-state", 'GET', $desktopToken);
    check(in_array($browserId, $desktopState['json']['revoked_device_ids'] ?? [], true),
        'the revoked browser is listed as a revoked device');
    fwrite(STDOUT, "SIGNING_MULTI_DEVICE_OK\n");
} finally {
    if (is_resource($process)) { proc_terminate($process); proc_close($process); }
    foreach (glob($directory . '/*') ?: [] as $file) unlink($file);
    @rmdir($directory);
}
