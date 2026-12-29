<?php
declare(strict_types=1);

use KeyVault\XServer\Application;
use KeyVault\XServer\Config;
use KeyVault\XServer\Database;

require dirname(__DIR__) . '/src/autoload.php';

function assertReadiness(bool $condition, string $message): void
{
    if (!$condition) throw new RuntimeException($message);
}

function runReadinessApplication(): never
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
    $database = (new ReflectionClass(Database::class))->newInstanceWithoutConstructor();
    $database->pdo = $pdo;
    (new Application($config, $database))->run();
}

if (PHP_SAPI === 'cli-server') runReadinessApplication();

/** @return array<string,list<string>> */
function readinessSchema(): array
{
    return [
        'organizations' => ['organization_id'],
        'users' => ['user_id'],
        'devices' => ['scope', 'client_type', 'revoked_at', 'token_hash', 'bootstrap_credential_replaced_at'],
        'user_revocation_state' => ['organization_id', 'revision', 'minimum_epoch', 'row_sha256'],
        'revocation_history' => ['organization_id', 'revision', 'record_sha256', 'payload_json', 'signature'],
        'owner_signing_roots' => ['organization_id', 'user_id', 'device_id', 'signing_key_id', 'public_key_base64url', 'key_generation'],
        'vault_rotation_operations' => ['organization_id', 'operation_id', 'device_id', 'request_hash', 'record_json', 'signature'],
        'vault_rotation_snapshots' => ['organization_id', 'operation_id', 'space_id', 'revision', 'envelope_json'],
        'vault_recipient_keys' => ['device_id', 'user_id', 'organization_id', 'signing_key_id', 'signing_generation',
            'recipient_generation', 'recipient_public_key', 'signature'],
        'device_signing_keys' => ['organization_id', 'device_id', 'signing_key_id', 'key_generation', 'algorithm',
            'public_key_base64url', 'minimum_unlock_epoch', 'registry_revision', 'operation_id', 'row_sha256'],
        'signing_key_revocations' => ['device_id', 'signing_key_id', 'revocation_revision', 'minimum_epoch',
            'organization_id', 'row_sha256'],
        'invitations' => ['code_hash', 'claimed_at', 'expires_at', 'staff_protocol_version'],
        'staff_provisionings' => ['state', 'provisioning_token_hash', 'encrypted_owner_bundle_json',
            'recipient_confirmation', 'sender_confirmation', 'staff_signing_public_key',
            'shared_envelope_json', 'personal_envelope_json', 'expected_shared_revision'],
        'spaces' => ['revision', 'envelope_json', 'payload_hash'],
        'pending_shared_key_rotations' => ['space_id', 'operation_id', 'revision'],
        'staff_key_rotation_snapshots' => ['space_id', 'operation_id', 'revision', 'envelope_json'],
        'staff_key_rotation_deliveries' => ['space_id', 'revision', 'device_id', 'recipient_generation', 'encrypted_json'],
        'space_members' => ['space_id', 'user_id', 'permission'],
        'vault_rotation_deliveries' => ['space_id', 'revision', 'device_id', 'recipient_generation', 'encrypted_json'],
        'vault_rotation_exclusions' => ['space_id', 'revision', 'device_id', 'excluded_by_device_id', 'excluded_at'],
        'staff_status_events' => ['action', 'details_json'],
        'device_pairings' => ['pairing_id', 'organization_id', 'user_id', 'initiated_by_device_id', 'pairing_mode',
            'target_device_id', 'code_hash', 'state', 'new_device_id', 'new_device_name', 'client_type',
            'new_device_public_key', 'new_device_signing_public_key', 'sender_public_key',
            'recipient_confirmation', 'sender_confirmation', 'approver_public_key',
            'encrypted_transfer_json', 'device_token_hash', 'device_certificate_json', 'recovery_approval_json',
            'expires_at', 'created_at', 'joined_at', 'approved_at', 'completed_at'],
        'owner_transfers' => ['transfer_id', 'organization_id', 'old_owner_user_id', 'target_user_id',
            'initiated_by_device_id', 'code_hash', 'state', 'target_public_key', 'owner_public_key',
            'encrypted_owner_bundle_json', 'wrapped_management_key_json', 'expires_at', 'created_at',
            'target_ready_at', 'owner_provisioned_at', 'target_wrapped_at', 'completed_at',
            'target_device_id', 'target_device_name', 'target_signing_key_json', 'rotation_candidate_json',
            'rotation_approval_json', 'rotation_generation', 'joined_by_device_id',
            'recipient_confirmation', 'sender_confirmation'],
        'auth_failures' => ['client_hash', 'failure_count', 'reset_at'],
        'use_only_trust_registries' => ['organization_id', 'revision', 'iv', 'ciphertext'],
        'device_fill_keys' => ['device_id', 'user_id', 'organization_id', 'device_fill_key_id', 'key_generation',
            'algorithm', 'public_key_base64url', 'operation_id', 'created_at', 'updated_at', 'revoked_at', 'signature'],
        'use_only_shares' => ['share_id', 'organization_id', 'owner_user_id', 'recipient_user_id', 'scope_kind',
            'scope_root_id', 'access_mode', 'schema_version', 'created_at', 'revoked_at', 'revision',
            'created_by_device_id'],
        'use_only_catalog_entries' => ['share_id', 'entry_ref', 'schema_version', 'access_mode', 'usable', 'revision'],
        'use_only_credential_capsules' => ['share_id', 'entry_ref', 'recipient_device_id', 'device_fill_key_id',
            'schema_version', 'capsule_revision', 'algorithm', 'sender_public_key', 'salt', 'nonce', 'ciphertext',
            'ciphertext_sha256', 'catalog_envelope_json'],
    ];
}

function createReadinessDatabase(string $path, ?string $omittedTable = null, ?string $omittedColumn = null): void
{
    $pdo = new PDO('sqlite:' . $path, '', '', [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION]);
    foreach (readinessSchema() as $table => $columns) {
        if ($table === $omittedTable && $omittedColumn === null) continue;
        if ($table === $omittedTable && $omittedColumn !== null) {
            $columns = array_values(array_filter($columns, static fn(string $column): bool => $column !== $omittedColumn));
        }
        $definitions = array_map(static fn(string $column): string => '"' . $column . '" TEXT', $columns);
        $pdo->exec('CREATE TABLE "' . $table . '" (' . implode(', ', $definitions) . ')');
    }
    $pdo = null;
}

/** @return array{status:int,body:string} */
function readinessHttpRequest(string $url): array
{
    $context = stream_context_create(['http' => [
        'method' => 'GET',
        'header' => "Accept: application/json\r\nConnection: close\r\n",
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

function readinessLoopbackPort(): int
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

function removeReadinessPath(string $path): void
{
    if (is_file($path) && !unlink($path)) throw new RuntimeException("Could not remove test file: {$path}");
}

function checkReadinessCase(string $root, string $label, int $expectedStatus,
    ?string $omittedTable = null, ?string $omittedColumn = null): void
{
    $directory = $root . DIRECTORY_SEPARATOR . $label;
    if (!mkdir($directory, 0700) && !is_dir($directory)) throw new RuntimeException("Could not create {$label} directory.");
    $databasePath = $directory . DIRECTORY_SEPARATOR . 'vault.sqlite';
    $configPath = $directory . DIRECTORY_SEPARATOR . 'config.php';
    $stdoutPath = $directory . DIRECTORY_SEPARATOR . 'server.stdout.log';
    $stderrPath = $directory . DIRECTORY_SEPARATOR . 'server.stderr.log';
    $process = null;
    try {
        createReadinessDatabase($databasePath, $omittedTable, $omittedColumn);
        $config = '<?php return ' . var_export([
            'dsn' => 'sqlite:' . $databasePath,
            'database_user' => 'sqlite',
            'database_password' => 'sqlite',
            'allowed_origins' => ['http://127.0.0.1'],
        ], true) . ';';
        if (file_put_contents($configPath, $config) === false) throw new RuntimeException('Could not write test config.');
        $port = readinessLoopbackPort();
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
            $health = readinessHttpRequest($baseUrl . '/api/v1/health');
            if ($health['status'] === 200) break;
            usleep(50_000);
        } while (microtime(true) < $deadline);
        assertReadiness($health['status'] === 200, "{$label}: PHP server did not become ready.");
        $response = readinessHttpRequest($baseUrl . '/api/v1/readiness');
        assertReadiness($response['status'] === $expectedStatus,
            "{$label}: expected HTTP {$expectedStatus}, received {$response['status']} with {$response['body']}.");
        $body = json_decode($response['body'], true, 16, JSON_THROW_ON_ERROR);
        if ($expectedStatus === 200) {
            assertReadiness($body === ['status' => 'ready', 'schemaVersion' => 3, 'capabilities' => [
                'encrypted-space-sync', 'staff-zero-knowledge-provisioning', 'device-revocation', 'staff-suspension',
                'staff-reactivation', 'signer-revocation-snapshot-v1', 'signer-registration-state-v1',
            ]], "{$label}: readiness body changed.");
        } else {
            assertReadiness(($body['error']['code'] ?? null) === 'INCOMPATIBLE_CLIENT',
                "{$label}: schema rejection code changed.");
            assertReadiness(($body['error']['message'] ?? null) === 'Server schema is not ready',
                "{$label}: schema rejection message changed.");
        }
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
            $configPath, $stdoutPath, $stderrPath] as $path) removeReadinessPath($path);
        if (is_dir($directory) && !rmdir($directory)) throw new RuntimeException("Could not remove {$label} directory.");
    }
}

$root = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'key-vault-xserver-readiness-' . bin2hex(random_bytes(8));
if (!mkdir($root, 0700) && !is_dir($root)) throw new RuntimeException('Could not create the test root.');
try {
    checkReadinessCase($root, 'all-required-schema', 200);
    foreach (['device_pairings', 'owner_transfers', 'auth_failures', 'device_fill_keys', 'use_only_trust_registries', 'use_only_shares',
        'use_only_catalog_entries', 'use_only_credential_capsules'] as $table) {
        checkReadinessCase($root, 'missing-' . str_replace('_', '-', $table), 503, $table);
    }
    checkReadinessCase($root, 'missing-owner-transfer-confirmation', 503, 'owner_transfers', 'sender_confirmation');
    checkReadinessCase($root, 'missing-vault-recipient-keys', 503, 'vault_recipient_keys');
    checkReadinessCase($root, 'missing-vault-recipient-signature', 503, 'vault_recipient_keys', 'signature');
    checkReadinessCase($root, 'missing-device-fill-key-column', 503, 'device_fill_keys', 'public_key_base64url');
    checkReadinessCase($root, 'missing-catalog-envelope-column', 503, 'use_only_credential_capsules', 'catalog_envelope_json');
    checkReadinessCase($root, 'missing-existing-organizations', 503, 'organizations');
} finally {
    if (is_dir($root) && !rmdir($root)) throw new RuntimeException('Could not remove the test root.');
}

fwrite(STDOUT, "readiness_contract ok: 15 cases\n");
