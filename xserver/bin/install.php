<?php
declare(strict_types=1);

use KeyVault\XServer\Config;
use KeyVault\XServer\Database;
use KeyVault\XServer\Security;
use KeyVault\XServer\Validator;

if (PHP_VERSION_ID < 80100) {
    fwrite(STDERR, 'Installation failed: PHP 8.1 or later is required; this command uses PHP ' . PHP_VERSION . ".\n");
    exit(1);
}

require dirname(__DIR__) . '/src/autoload.php';

if (PHP_SAPI !== 'cli') {
    fwrite(STDERR, "This installer can only run from the command line.\n");
    exit(1);
}

/** @return array<string,mixed> */
function readBootstrapPackage(string $path): array
{
    if (!is_file($path) || !is_readable($path)) throw new RuntimeException('Bootstrap package is not readable.');
    $raw = file_get_contents($path);
    if ($raw === false || strlen($raw) > 1024 * 1024) throw new RuntimeException('Bootstrap package is invalid or too large.');
    $decoded = json_decode($raw, false, 64, JSON_THROW_ON_ERROR);
    if (!is_object($decoded)) throw new RuntimeException('Bootstrap package must be a JSON object.');
    $package = get_object_vars($decoded);
    if (
        ($package['format'] ?? null) !== 'key-vault-xserver-bootstrap' || ($package['version'] ?? null) !== 1) {
        throw new RuntimeException('Bootstrap package format or version is invalid.');
    }
    $bootstrap = $package['bootstrap'] ?? null;
    if (!is_object($bootstrap)) throw new RuntimeException('Bootstrap data is missing.');
    return get_object_vars($bootstrap);
}

/** @param array<string,mixed> $bootstrap */
function requiredText(array $bootstrap, string $key, int $maximum): string
{
    $value = $bootstrap[$key] ?? null;
    if (!is_string($value) || trim($value) === '' || strlen($value) > $maximum) {
        throw new RuntimeException("Bootstrap field {$key} is invalid.");
    }
    return trim($value);
}

function migrate(PDO $pdo, string $schemaPath): void
{
    $schema = file_get_contents($schemaPath);
    if ($schema === false) throw new RuntimeException('Database schema could not be read.');
    foreach (preg_split('/;\s*(?:\r?\n|$)/', $schema) ?: [] as $statement) {
        if (trim($statement) !== '') $pdo->exec($statement);
    }
}

function insertOwnerSigningRoot(PDO $pdo, string $organizationId, string $userId, string $deviceId,
    string $keyId, string $publicKey): void
{
    $insert = $pdo->prepare('INSERT INTO owner_signing_roots
        (organization_id, user_id, device_id, signing_key_id, public_key_base64url, key_generation)
        VALUES (?, ?, ?, ?, ?, 1)');
    $insert->execute([$organizationId, $userId, $deviceId, $keyId, $publicKey]);
}

function bindOwnerSigningKey(PDO $pdo, string $fingerprint): void
{
    if (preg_match('/^(?:[a-f0-9]{4}-){7}[a-f0-9]{4}$/iD', $fingerprint) !== 1) {
        throw new RuntimeException('Owner signing fingerprint format is invalid.');
    }
    $normalized = strtolower(str_replace('-', '', $fingerprint));
    $pdo->beginTransaction();
    try {
        $rows = $pdo->query("SELECT k.* FROM device_signing_keys k
            JOIN organizations o ON o.organization_id = k.organization_id AND o.owner_user_id = k.user_id
            JOIN users u ON u.user_id = k.user_id AND u.organization_id = k.organization_id
            JOIN devices d ON d.device_id = k.device_id AND d.user_id = k.user_id
            LEFT JOIN signing_key_revocations r ON r.user_id = k.user_id AND r.signing_key_id = k.signing_key_id
            WHERE u.role = 'owner' AND u.status = 'active' AND d.scope = 'full' AND d.revoked_at IS NULL
                AND k.key_generation = 1 AND k.algorithm = 'Ed25519' AND r.signing_key_id IS NULL
            FOR UPDATE")->fetchAll();
        $matches = [];
        foreach ($rows as $row) {
            $public = Security::decodeBase64Url($row['public_key_base64url']);
            if (!is_string($public) || strlen($public) !== 32 ||
                !hash_equals($normalized, substr(hash('sha256', $public), 0, 32))) continue;
            $expected = hash('sha256', json_encode(['device_signing_keys', 1, $row['organization_id'], $row['user_id'],
                $row['device_id'], $row['signing_key_id'], 1, 'Ed25519', $row['public_key_base64url'],
                (int)$row['minimum_unlock_epoch'], (int)$row['registry_revision'], $row['operation_id'],
                $row['created_at'], $row['updated_at']], JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR));
            if (!hash_equals($expected, $row['row_sha256'])) throw new RuntimeException('Owner signing registry row is invalid.');
            $matches[] = $row;
        }
        if (count($matches) !== 1) throw new RuntimeException('No unique active Owner signing key matches the fingerprint.');
        $row = $matches[0];
        $check = $pdo->prepare('SELECT 1 FROM owner_signing_roots WHERE organization_id = ? FOR UPDATE');
        $check->execute([$row['organization_id']]);
        if ($check->fetchColumn() !== false) throw new RuntimeException('The initial Owner signing key is already bound.');
        insertOwnerSigningRoot($pdo, $row['organization_id'], $row['user_id'], $row['device_id'],
            Validator::uuid($row['signing_key_id'], 'signingKeyId'), $row['public_key_base64url']);
        $pdo->commit();
    } catch (Throwable $error) {
        if ($pdo->inTransaction()) $pdo->rollBack();
        throw $error;
    }
}

$arguments = $argv;
array_shift($arguments);
$migrateOnly = in_array('--migrate-only', $arguments, true);
$arguments = array_values(array_filter($arguments, static fn(string $value): bool => $value !== '--migrate-only'));
$packagePath = $arguments[0] ?? null;

try {
    $config = Config::load();
    $missing = Security::missingExtension();
    if ($missing !== null) throw new RuntimeException($missing);
    $pdo = (new Database($config))->pdo;
    $unsupported = Database::unsupportedVersion((string)$pdo->query('SELECT VERSION()')->fetchColumn());
    if ($unsupported !== null) throw new RuntimeException($unsupported);
    // Binding a key belongs to an existing installation, whose schema only bin/migrate.php changes.
    if ($packagePath !== 'bind-owner-signing-key') migrate($pdo, dirname(__DIR__) . '/schema.sql');
    if ($migrateOnly) {
        fwrite(STDOUT, "Database schema is current.\n");
        exit(0);
    }
    if ($packagePath === 'bind-owner-signing-key') {
        if (count($arguments) !== 2 || !str_starts_with($arguments[1], '--fingerprint=')) {
            throw new RuntimeException('Usage: php bin/install.php bind-owner-signing-key --fingerprint=<fingerprint>');
        }
        bindOwnerSigningKey($pdo, substr($arguments[1], strlen('--fingerprint=')));
        fwrite(STDOUT, "Initial Owner signing key bound.\n");
        exit(0);
    }
    if ($packagePath === null) {
        throw new RuntimeException('Usage: php bin/install.php /absolute/path/bootstrap.json');
    }
    $bootstrap = readBootstrapPackage($packagePath);
    $organizationId = Validator::uuid($bootstrap['organizationId'] ?? null, 'organizationId');
    $ownerUserId = Validator::uuid($bootstrap['ownerUserId'] ?? null, 'ownerUserId');
    $ownerDeviceId = Validator::uuid($bootstrap['ownerDeviceId'] ?? null, 'ownerDeviceId');
    $organizationName = requiredText($bootstrap, 'organizationName', 128);
    $ownerEmail = strtolower(requiredText($bootstrap, 'ownerEmail', 320));
    if (!Validator::isEmail($ownerEmail)) throw new RuntimeException('Owner email is invalid.');
    $ownerDisplayName = requiredText($bootstrap, 'ownerDisplayName', 128);
    $ownerDeviceName = requiredText($bootstrap, 'ownerDeviceName', 128);
    $ownerDeviceToken = requiredText($bootstrap, 'ownerDeviceToken', 256);
    $ownerSigningKey = null;
    if (array_key_exists('ownerSigningKey', $bootstrap)) {
        if (!is_object($bootstrap['ownerSigningKey'])) throw new RuntimeException('Owner signing key is invalid.');
        $ownerSigningKey = get_object_vars($bootstrap['ownerSigningKey']);
        if (count($ownerSigningKey) !== 3 || ($ownerSigningKey['generation'] ?? null) !== 1 ||
            Security::decodedBase64UrlLength($ownerSigningKey['publicKey'] ?? null) !== 32) {
            throw new RuntimeException('Owner signing key is invalid.');
        }
        $ownerSigningKey['signingKeyId'] = Validator::uuid($ownerSigningKey['signingKeyId'] ?? null, 'signingKeyId');
    }
    if (Security::decodedBase64UrlLength($ownerDeviceToken) !== 32) {
        throw new RuntimeException('Owner device token must contain exactly 32 random bytes in Base64URL form.');
    }
    $managementKey = $bootstrap['encryptedManagementKey'] ?? null;
    if (!is_object($managementKey)) {
        throw new RuntimeException('encryptedManagementKey must be an encrypted object.');
    }
    $managementKeyJson = json_encode($managementKey,
        JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR);
    $now = (new DateTimeImmutable('now', new DateTimeZone('UTC')))->format('Y-m-d\TH:i:s.v\Z');

    $lock = $pdo->query("SELECT GET_LOCK('key-vault-owner-bootstrap-v1', 10)")->fetchColumn();
    if ((int)$lock !== 1) throw new RuntimeException('Could not acquire the one-time bootstrap lock.');
    try {
        $pdo->beginTransaction();
        $count = (int)$pdo->query('SELECT COUNT(*) FROM organizations')->fetchColumn();
        if ($count !== 0) {
            $pdo->rollBack();
            throw new RuntimeException('Bootstrap refused: an organization already exists.');
        }
        $organization = $pdo->prepare('INSERT INTO organizations
            (organization_id, name, owner_user_id, encrypted_management_key_json, created_at)
            VALUES (?, ?, ?, ?, ?)');
        $organization->execute([$organizationId, $organizationName, $ownerUserId, $managementKeyJson, $now]);
        $user = $pdo->prepare("INSERT INTO users
            (user_id, organization_id, email, display_name, role, status, created_at)
            VALUES (?, ?, ?, ?, 'owner', 'active', ?)");
        $user->execute([$ownerUserId, $organizationId, $ownerEmail, $ownerDisplayName, $now]);
        $stateHash = hash('sha256', json_encode(['user_revocation_state', 1, $organizationId, $ownerUserId, 0, 0, $now],
            JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR));
        $revocationState = $pdo->prepare('INSERT INTO user_revocation_state
            (organization_id, user_id, revision, minimum_epoch, updated_at, row_sha256)
            VALUES (?, ?, 0, 0, ?, ?)');
        $revocationState->execute([$organizationId, $ownerUserId, $now, $stateHash]);
        $device = $pdo->prepare('INSERT INTO devices
            (device_id, user_id, token_hash, name, created_at) VALUES (?, ?, ?, ?, ?)');
        $device->execute([$ownerDeviceId, $ownerUserId, Security::tokenHash($ownerDeviceToken), $ownerDeviceName, $now]);
        if ($ownerSigningKey !== null) {
            insertOwnerSigningRoot($pdo, $organizationId, $ownerUserId, $ownerDeviceId,
                $ownerSigningKey['signingKeyId'], $ownerSigningKey['publicKey']);
        }
        $pdo->commit();
    } catch (Throwable $error) {
        if ($pdo->inTransaction()) $pdo->rollBack();
        throw $error;
    } finally {
        $pdo->query("SELECT RELEASE_LOCK('key-vault-owner-bootstrap-v1')")->fetchColumn();
    }
    fwrite(STDOUT, "Key Vault Owner bootstrap completed exactly once.\n");
    fwrite(STDOUT, "Delete the bootstrap JSON from the server once the app has connected.\n");
} catch (Throwable $error) {
    // CLI receives only validation/installation messages. SQL statements, credentials, tokens and JSON are never printed.
    $message = $error instanceof PDOException ? 'A database operation failed; verify config.local.php and the schema. ' . Database::failureReason($error) : $error->getMessage();
    fwrite(STDERR, 'Installation failed: ' . $message . "\n");
    exit(1);
}
