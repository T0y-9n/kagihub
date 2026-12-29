<?php
declare(strict_types=1);

use KeyVault\XServer\Security;
use KeyVault\XServer\ApiException;
use KeyVault\XServer\Application;
use KeyVault\XServer\Config;
use KeyVault\XServer\Validator;

require dirname(__DIR__) . '/src/autoload.php';

function assertTrue(bool $condition, string $message): void
{
    if (!$condition) throw new RuntimeException($message);
}

/** @param list<string> $origins */
function loadTestConfig(array $origins): Config
{
    $path = tempnam(sys_get_temp_dir(), 'key-vault-config-test-');
    if ($path === false) throw new RuntimeException('Could not create a temporary config file.');
    $contents = '<?php return ' . var_export([
        'dsn' => 'mysql:host=localhost;dbname=test',
        'database_user' => 'test',
        'database_password' => 'test',
        'allowed_origins' => $origins,
    ], true) . ';';
    if (file_put_contents($path, $contents) === false) {
        @unlink($path);
        throw new RuntimeException('Could not write a temporary config file.');
    }
    try {
        return Config::load($path);
    } finally {
        @unlink($path);
    }
}

putenv('KV_ALLOWED_ORIGINS');
foreach (['*', 'http://vault.example.test', 'https://vault.example.test/path'] as $invalidOrigin) {
    try {
        loadTestConfig([$invalidOrigin]);
        throw new RuntimeException("Unsafe CORS origin was accepted: {$invalidOrigin}");
    } catch (RuntimeException $error) {
        assertTrue(str_starts_with($error->getMessage(), 'Allowed origins') ||
            str_starts_with($error->getMessage(), 'An allowed origin'),
            "Unexpected CORS validation error for {$invalidOrigin}");
    }
}
$httpsConfig = loadTestConfig(['https://vault.example.test']);
assertTrue($httpsConfig->allowedOrigins === ['https://vault.example.test'], 'Exact HTTPS origin must be accepted.');
$loopbackConfig = loadTestConfig(['http://127.0.0.1:5173']);
assertTrue($loopbackConfig->allowedOrigins === ['http://127.0.0.1:5173'], 'Loopback HTTP origin must be accepted.');

$ipv6Config = loadTestConfig(['http://[::1]:5173']);
assertTrue($ipv6Config->allowedOrigins === ['http://[::1]:5173'], 'IPv6 loopback HTTP origin must be accepted.');

$deployHtaccess = file_get_contents(dirname(__DIR__) . '/deploy/.htaccess');
assertTrue(is_string($deployHtaccess) &&
    str_contains($deployHtaccess, 'Header always set Content-Security-Policy "default-src \'none\'"'),
    'API deploy .htaccess must override the parent PWA CSP.');

$secret = Security::secret(32);
assertTrue(Security::decodedBase64UrlLength($secret) === 32, 'Generated tokens must contain 32 bytes.');
assertTrue(Security::decodeBase64Url($secret) !== null, 'Generated tokens must be canonical Base64URL.');
assertTrue(Security::decodeBase64Url($secret . '=') === null, 'Padded Base64URL must be rejected.');
$hash = Security::tokenHash('test-token');
assertTrue(strlen($hash) === 32, 'Token hashes must contain 32 bytes.');
assertTrue(Security::safeHashEquals($hash, Security::tokenHash('test-token')), 'Equal token hashes must match.');
assertTrue(!Security::safeHashEquals($hash, Security::tokenHash('other-token')), 'Different token hashes must not match.');
assertTrue(preg_match('/^[0-9a-f-]{36}$/D', Security::uuidV4()) === 1, 'Generated UUID must be printable.');
assertTrue(Validator::object((object)[]) === [], 'An empty JSON object must be accepted.');
try {
    Validator::object([]);
    throw new RuntimeException('A JSON array must not be accepted as an object.');
} catch (ApiException) {
    // Expected.
}

$spaceId = '00000000-0000-4000-8000-000000000101';
$envelope = [
    'format' => 'key-vault-envelope', 'formatVersion' => 1,
    'vaultId' => '00000000-0000-4000-8000-000000000102', 'spaceId' => $spaceId,
    'kdf' => ['name' => 'argon2id'],
    'wrappedKeys' => [[
        'recipientType' => 'user', 'recipientId' => 'owner', 'algorithm' => 'AES-GCM',
        'iv' => Security::base64Url(str_repeat('i', 12)),
        'ciphertext' => Security::base64Url(str_repeat('w', 32)),
    ]],
    'payload' => [
        'algorithm' => 'AES-GCM', 'iv' => Security::base64Url(str_repeat('p', 12)),
        'ciphertext' => Security::base64Url(str_repeat('c', 32)),
    ],
    'payloadHash' => Security::base64Url(str_repeat('h', 32)),
];
$validated = Validator::envelope($envelope, $spaceId, 64 * 1024);
assertTrue($validated['payloadHash'] === $envelope['payloadHash'], 'Envelope validation must preserve opaque hashes.');
Validator::assertEnvelopeKeyUpdateAllowed($validated['json'], $validated['json']);
$changedPayloadEnvelope = $envelope;
$changedPayloadEnvelope['payload']['ciphertext'] = Security::base64Url(str_repeat('n', 32));
$changedPayloadEnvelope['payloadHash'] = Security::base64Url(str_repeat('n', 32));
$changedPayload = Validator::envelope($changedPayloadEnvelope, $spaceId, 64 * 1024);
Validator::assertEnvelopeKeyUpdateAllowed($changedPayload['json'], $validated['json']);
foreach (['vaultId', 'kdf', 'wrappedKeys'] as $immutableKey) {
    $changed = $envelope;
    if ($immutableKey === 'vaultId') $changed['vaultId'] = '00000000-0000-4000-8000-000000000103';
    if ($immutableKey === 'kdf') $changed['kdf']['iterations'] = 4;
    if ($immutableKey === 'wrappedKeys') $changed['wrappedKeys'] = [[
        'recipientType' => 'user', 'recipientId' => 'other', 'algorithm' => 'AES-GCM',
        'iv' => Security::base64Url(str_repeat('i', 12)),
        'ciphertext' => Security::base64Url(str_repeat('w', 32)),
    ]];
    $changedValidated = Validator::envelope($changed, $spaceId, 64 * 1024);
    try {
        Validator::assertEnvelopeKeyUpdateAllowed($changedValidated['json'], $validated['json']);
        throw new RuntimeException("Normal update changed {$immutableKey}.");
    } catch (ApiException $error) {
        assertTrue($error->status === 400, "Changing {$immutableKey} must be a client error.");
    }
}
try {
    Validator::envelope($envelope, '00000000-0000-4000-8000-000000000999', 64 * 1024);
    throw new RuntimeException('Envelope identity mismatch was accepted.');
} catch (ApiException $error) {
    assertTrue($error->status === 400, 'Envelope identity mismatch must be a client error.');
}

$application = file_get_contents(dirname(__DIR__) . '/src/Application.php');
$validatorSrc = file_get_contents(dirname(__DIR__) . '/src/Validator.php');
assertTrue(is_string($validatorSrc) && str_contains($validatorSrc, '(?:\\.\\d+)?Z'),
    'UTC RFC3339 must allow optional fractional seconds.');
foreach ([
    '/api/v1/health', '/api/v1/meta', '/api/v1/readiness', '/api/v1/invitations/', '/api/v1/devices/',
    '/api/v1/spaces', '/revisions', '/api/v1/owner/users', '/api/v1/owner/mirror-devices',
    '/api/v1/owner/invitations', '/personal-space', '/api/v1/devices', '/api/v1/owner-transfer/',
    '/api/v1/owner/transfer', '/suspend', '/reactivate', '/status-events', '/api/v1/devices/recover-current',
    '/api/v1/devices/fill-key', '/api/v1/use-only-shares', '/api/v1/use-only-fill/status',
    '/api/v1/use-only-fill/capsule', '/api/v1/use-only-fill/recipient-keys',
    '/api/v1/unlock-key/management-wrap', "\$path === '/api/v1/unlock-key'",
] as $route) {
    assertTrue(is_string($application) && str_contains($application, $route), "Missing API contract route: {$route}");
}
foreach (['startDevicePairing', 'joinDevicePairing', 'approveDevicePairing', 'completeDevicePairing',
    'acknowledgeDevicePairing', 'cancelDevicePairing', 'expireStaleDevicePairings',
    "state IN ('pending', 'joined', 'approved') AND expires_at <= ?",
    'ECDH-P256+HKDF-SHA256+AES-256-GCM'] as $pairingContract) {
    assertTrue(is_string($application) && str_contains($application, $pairingContract),
        "Missing device pairing contract: {$pairingContract}");
}
$reconnectJoin = strpos((string)$application, '$reconnect ? null : $deviceId');
$reconnectTokenAuthority = strpos((string)$application,
    'Security::safeHashEquals(Security::tokenHash($deviceToken), (string)$target[\'token_hash\'])');
$reconnectCompletedRetry = strpos((string)$application, 'if ($alreadyCompleted) return;');
$pairingTerminalWrite = strpos((string)$application,
    "UPDATE device_pairings SET state = 'completed', completed_at = ?", $reconnectCompletedRetry ?: 0);
assertTrue($reconnectJoin !== false && str_contains((string)$application, 'device_token_hash = NULL'),
    'Reconnect history must keep new_device_id and device_token_hash null so reissue cannot hit unique indexes.');
assertTrue($reconnectTokenAuthority !== false,
    'Reconnect ACK must authenticate directly against the target device token hash.');
assertTrue(str_contains((string)$application, "\$alreadyCompleted = \$row['state'] === 'completed';") &&
    $reconnectCompletedRetry !== false && $pairingTerminalWrite !== false &&
    $reconnectCompletedRetry < $pairingTerminalWrite,
    'Exact reconnect ACK retry must return the completed result before any terminal write.');
foreach (['startOwnerTransfer', 'joinOwnerTransfer', 'provisionOwnerTransfer', 'wrapOwnerTransfer',
    'finalizeOwnerTransfer', 'encryptedOwnerTransferJson', 'mirrorRevokedCount', 'suspendStaff', 'listOwnDevices',
    'removedMembershipCount', 'reactivateStaff', 'listStaffStatusEvents', 'recordStaffStatusEvent', 'staff_status_events',
    'restoredMembershipCount', 'staff-reactivation', 'putDeviceFillKey', 'createUseOnlyShare',
    'revokeUseOnlyShare', 'useOnlyFillLookup', 'DEVICE_NOT_REGISTERED',
    '相手の端末登録後に共有してください', "onlyKeys(\$body, ['capsules', 'catalog', 'catalog_envelopes'])",
    'capsule_revision downgrade is not allowed', 'capsule ciphertext conflict',
    'SELECT schema_version, usable, revision FROM use_only_catalog_entries', 'assertEnvelopeKeyUpdateAllowed',
    'Management key wrap generation must increase by one with a KDF',
    "(int)\$capsule['capsule_revision'] !== (int)\$share['revision']"] as $contract) {
    assertTrue(is_string($application) && str_contains($application, $contract), "Missing Owner/device contract: {$contract}");
}
foreach (['READINESS_REQUIRED_COLUMNS', 'READINESS_USE_ONLY_COLUMNS', 'Database::USE_ONLY_TABLES',
    'WHERE 1 = 0', 'catch (PDOException)', "'schemaVersion'=>3",
    'staff-zero-knowledge-provisioning', 'signer-revocation-snapshot-v1',
    'signer-registration-state-v1'] as $readinessContract) {
    assertTrue(is_string($application) && str_contains($application, $readinessContract),
        "Missing readiness contract: {$readinessContract}");
}
assertTrue(is_string($application) && !str_contains($application, 'SELECT DATABASE()') &&
    !str_contains($application, 'information_schema.tables') && !str_contains($application, 'information_schema.columns'),
    'Application readiness must use engine-neutral empty selects instead of MySQL metadata queries.');
assertTrue(is_string($application) && !str_contains($application, 'Device pairing is not implemented in MVP'),
    'Device pairing must not remain a 501 placeholder.');
foreach (['mirror-read', 'assertDeviceScope', 'Mirror credentials are read-only', "'kvmr_' . Security::secret()"] as $mirrorContract) {
    assertTrue(is_string($application) && str_contains($application, $mirrorContract),
        "Missing read-only mirror authorization contract: {$mirrorContract}");
}
$schema = file_get_contents(dirname(__DIR__) . '/schema.sql');
foreach (['device_pairings', 'device_token_hash', 'new_device_public_key', "'iphone'", "'approved'",
    "scope ENUM('full', 'mirror-read')", 'staff_provisionings', 'owner_transfers', "'target-wrapped'",
    'user_revocation_state', 'device_signing_keys', 'signing_key_revocations', 'devices_user_device',
    'FOREIGN KEY (user_id, device_id)', 'revocation_revision', 'minimum_epoch',
    'public_key_base64url', 'registry_revision', 'operation_id', 'row_sha256',
    'device_signing_keys_signing_key', 'device_signing_keys_operation',
    'device_fill_keys', 'use_only_shares', 'use_only_catalog_entries',
    'use_only_credential_capsules', "ENUM('use_only')", "ENUM('entry', 'folder', 'space')"] as $schemaContract) {
    assertTrue(is_string($schema) && str_contains($schema, $schemaContract), "Missing pairing schema: {$schemaContract}");
}
assertTrue(strpos((string)$schema, 'CREATE TABLE IF NOT EXISTS invitations') <
    strpos((string)$schema, 'CREATE TABLE IF NOT EXISTS staff_provisionings'),
    'Fresh install must create invitations before its staff_provisionings foreign key.');
$migration = file_get_contents(dirname(__DIR__) . '/bin/migrate.php');
foreach (['GET_LOCK', 'ADD COLUMN IF NOT EXISTS client_type', 'ADD COLUMN IF NOT EXISTS scope',
    'CREATE TABLE IF NOT EXISTS device_pairings',
    'MODIFY encrypted_transfer_json LONGTEXT', 'CREATE TABLE IF NOT EXISTS staff_provisionings',
    'CREATE TABLE IF NOT EXISTS owner_transfers', 'CREATE TABLE IF NOT EXISTS user_revocation_state',
    'CREATE TABLE IF NOT EXISTS device_signing_keys', 'CREATE TABLE IF NOT EXISTS signing_key_revocations',
    'INSERT IGNORE INTO user_revocation_state', 'row_sha256',
    'information_schema.statistics', 'devices_user_device',
    'CREATE TABLE IF NOT EXISTS device_fill_keys',
    'CREATE TABLE IF NOT EXISTS use_only_shares',
    'CREATE TABLE IF NOT EXISTS use_only_catalog_entries',
    'CREATE TABLE IF NOT EXISTS use_only_credential_capsules'] as $migrationContract) {
    assertTrue(is_string($migration) && str_contains($migration, $migrationContract),
        "Missing non-destructive migration contract: {$migrationContract}");
}
$schemaCheck = file_get_contents(dirname(__DIR__) . '/bin/check-schema.php');
foreach (['information_schema.tables', 'information_schema.columns', 'encrypted_transfer_json', 'longtext',
    'user_revocation_state', 'signing_key_revocations', 'devices_user_device', 'ORDER BY seq_in_index',
    'device_signing_keys', 'row_sha256', "[['user_id', 0], ['device_id', 0]]", 'is_nullable',
    "['new_device_id', 'device_token_hash']", 'device_fill_keys', 'use_only_shares',
    'use_only_catalog_entries', 'use_only_credential_capsules'] as $schemaCheckContract) {
    assertTrue(is_string($schemaCheck) && str_contains($schemaCheck, $schemaCheckContract),
        "Missing read-only schema verification contract: {$schemaCheckContract}");
}
$releaseVerifier = file_get_contents(dirname(__DIR__) . '/bin/verify-release.php');
foreach (['key-vault-xserver-release', 'containsSecrets', 'hash_equals', 'hash_file', 'array_diff_key'] as $releaseContract) {
    assertTrue(is_string($releaseVerifier) && str_contains($releaseVerifier, $releaseContract),
        "Missing release verification contract: {$releaseContract}");
}
$readme = file_get_contents(dirname(__DIR__) . '/README.md');
$backupPosition = strpos((string)$readme, 'DBバックアップ → release staging');
$migrationPosition = strpos((string)$readme, '$RELEASE_DIR/bin/migrate.php');
$checkPosition = strpos((string)$readme, '$RELEASE_DIR/bin/check-schema.php');
$swapPosition = strpos((string)$readme, 'mv -f "$WRAPPER_TMP" "$API_WRAPPER"');
$pwaPosition = strpos((string)$readme, 'mv -f "$DOCROOT/.sw.js.$RELEASE_ID.tmp" "$DOCROOT/sw.js"');
$preflightPosition = strpos((string)$readme, 'npm run preflight:production');
assertTrue($backupPosition !== false && $migrationPosition !== false && $checkPosition !== false &&
    $swapPosition !== false && $pwaPosition !== false && $preflightPosition !== false &&
    $backupPosition < $migrationPosition && $migrationPosition < $checkPosition &&
    $checkPosition < $swapPosition && $swapPosition < $pwaPosition && $pwaPosition < $preflightPosition,
    'Release instructions must keep backup, migration, schema check, atomic swap, PWA, and preflight order.');
assertTrue(str_contains((string)$readme, '/health`はDB接続の`SELECT 1`だけ'),
    'Health must not be documented as a schema migration gate.');
foreach (["WHERE transfer_id=? AND state='target-wrapped' AND expires_at>?", "scope='mirror-read' AND revoked_at IS NULL",
    "WHERE user_id=? AND scope='full' AND revoked_at IS NULL", 'FOR UPDATE',
    'revocation_snapshot', 'revoked_device_ids', 'revoked_signing_key_ids', 'minimum_epoch',
    'queryParameters', 'requiredIfMatchRevision', 'advanceRevocationState',
    'WHERE user_id = ? AND revision = ?', 'putDeviceSigningKey', 'getDeviceSigningState',
    'signingKeyRowHash', 'revocationRowHash', 'snapshot_sha256'] as $atomicContract) {
    assertTrue(str_contains((string)$application, $atomicContract), "Missing atomic state contract: {$atomicContract}");
}
assertTrue(substr_count((string)$application, '$this->advanceRevocationState(') === 6,
    'Exactly six mutation paths must advance the user revision, including last-full-device recovery.');
$recoverMethod = new ReflectionMethod(Application::class, 'recoverCurrentDevice');
$recoverStart = $recoverMethod->getStartLine();
$recoverEnd = $recoverMethod->getEndLine();
assertTrue(is_int($recoverStart) && is_int($recoverEnd), 'Device recovery source is required.');
$recoverSource = implode("\n", array_slice(explode("\n", (string)$application),
    $recoverStart - 1, $recoverEnd - $recoverStart + 1));
foreach (['authenticateRecoveryCandidate', 'FOR UPDATE', 'An active full device already exists',
    'Valid revoked full-device authentication is required', 'Replacement device or credential already exists',
    'UPDATE devices SET self_recovery_allowed = 0', 'INSERT INTO devices (device_id, user_id, token_hash',
    '$this->advanceRevocationState('] as $recoveryContract) {
    assertTrue(str_contains($recoverSource, $recoveryContract),
        "Missing last-full-device recovery contract: {$recoveryContract}");
}
assertTrue(preg_match('/\brevoked_at\s*=\s*NULL\b/i', $recoverSource) === 0,
    'Device recovery must preserve the old device revocation.');
$signingIdempotency = strpos((string)$application, '$current[\'operation_id\'] === $operationId');
$signingCas = strpos((string)$application, '(int)$state[\'revision\'] !== $expectedRevision');
assertTrue($signingIdempotency !== false && $signingCas !== false && $signingIdempotency < $signingCas,
    'Exact signing registration retry must resolve before stale revision CAS without writing.');
foreach (["['operation_id', 'signing_key_id', 'key_generation', 'algorithm',",
    "'public_key_base64url', 'minimum_unlock_epoch']", "!== 'Ed25519'",
    'base64UrlBytes($body[\'public_key_base64url\']', 'signing_key_id',
    'currentSigningDevice', 'assertSigningKeyRow', 'assertRevocationRow'] as $signingContract) {
    assertTrue(str_contains((string)$application, $signingContract), "Missing signing authority contract: {$signingContract}");
}
$installerPath = dirname(__DIR__) . '/bin/install.php';
if (is_file($installerPath)) {
    $installer = file_get_contents($installerPath);
    assertTrue(is_string($installer) && str_contains($installer, 'INSERT INTO user_revocation_state') &&
        str_contains($installer, 'row_sha256'),
        'Fresh Owner bootstrap must create its revocation state row in the same transaction.');
}

$applicationReflection = new ReflectionClass(Application::class);
$applicationInstance = $applicationReflection->newInstanceWithoutConstructor();
$queryParameters = $applicationReflection->getMethod('queryParameters');
$queryParameters->setAccessible(true);
$requiredIfMatch = $applicationReflection->getMethod('requiredIfMatchRevision');
$requiredIfMatch->setAccessible(true);
$savedServer = $_SERVER;
try {
    $_SERVER['REQUEST_URI'] = '/api/v1/devices/00000000-0000-4000-8000-000000000003?signing_key_id=code-rei-ipc-1&minimum_epoch=7';
    assertTrue($queryParameters->invoke($applicationInstance) === [
        'signing_key_id' => 'code-rei-ipc-1', 'minimum_epoch' => '7',
    ], 'Signing-key revocation query must preserve exactly the two canonical values.');
    $_SERVER['HTTP_IF_MATCH'] = '"41"';
    assertTrue($requiredIfMatch->invoke($applicationInstance) === 41,
        'Signing-key revocation must parse the snapshot revision from If-Match.');
    $_SERVER['REQUEST_URI'] = '/api/v1/devices/x?minimum_epoch=7&minimum_epoch=8';
    try {
        $queryParameters->invoke($applicationInstance);
        throw new RuntimeException('Duplicate revocation query fields were accepted.');
    } catch (ReflectionException $error) {
        throw $error;
    } catch (Throwable $error) {
        $actual = $error instanceof ReflectionException ? $error : ($error->getPrevious() ?? $error);
        assertTrue($actual instanceof ApiException && $actual->status === 400,
            'Duplicate revocation query fields must be rejected as a client error.');
    }
} finally {
    $_SERVER = $savedServer;
}
$config = file_get_contents(dirname(__DIR__) . '/src/Config.php');
assertTrue(is_string($config) && str_contains($config, "origin === '*'"), 'Wildcard CORS must be rejected.');
$application = file_get_contents(dirname(__DIR__) . '/src/Application.php');
assertTrue(is_string($application) && str_contains($application, "Content-Security-Policy: default-src 'none'"),
    'API responses must disable content execution.');
$invitationStart = strpos((string)$application, 'private function createInvitation(): void');
$invitationEnd = $invitationStart === false ? false : strpos((string)$application, 'private function getPersonalSpace', $invitationStart);
$invitationSource = $invitationStart === false || $invitationEnd === false
    ? '' : substr((string)$application, $invitationStart, $invitationEnd - $invitationStart);
assertTrue(str_contains($invitationSource, '$this->afterMinutes($version === 2 ? 15 : 24 * 60)'),
    'Version 2 staff invitations must expire after 15 minutes and version 1 after 24 hours.');
$publicIndex = file_get_contents(dirname(__DIR__) . '/public/index.php');
foreach (['Content-Security-Policy', 'X-Robots-Tag', 'Strict-Transport-Security'] as $failureHeader) {
    assertTrue(is_string($publicIndex) && str_contains($publicIndex, $failureHeader),
        "Bootstrap failure responses must include {$failureHeader}.");
}

fwrite(STDOUT, "Static/security contract checks passed.\n");
