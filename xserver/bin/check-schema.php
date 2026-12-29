<?php
declare(strict_types=1);

use KeyVault\XServer\Application;
use KeyVault\XServer\Config;
use KeyVault\XServer\Database;

require dirname(__DIR__) . '/src/autoload.php';

if (PHP_SAPI !== 'cli') {
    fwrite(STDERR, "This schema check can only run from the command line.\n");
    exit(1);
}

try {
    $pdo = (new Database(Config::load()))->pdo;
    $database = (string)$pdo->query('SELECT DATABASE()')->fetchColumn();
    if ($database === '') throw new RuntimeException('No database is selected.');

    Application::assertReadinessSchema($pdo);

    $requiredTables = ['device_pairings', 'staff_provisionings', 'owner_transfers', 'staff_status_events',
        'user_revocation_state', 'revocation_history', 'device_signing_keys', 'signing_key_revocations', 'vault_recipient_keys', 'owner_signing_roots',
        'device_fill_keys', 'use_only_trust_registries', 'use_only_shares', 'use_only_catalog_entries', 'use_only_credential_capsules'];
    $tableQuery = $pdo->prepare('SELECT COUNT(*) FROM information_schema.tables
        WHERE table_schema = ? AND table_name = ?');
    foreach ($requiredTables as $table) {
        $tableQuery->execute([$database, $table]);
        if ((int)$tableQuery->fetchColumn() !== 1) throw new RuntimeException("Missing table: {$table}");
    }

    $requiredColumns = [
        ['invitations', 'staff_protocol_version', 'tinyint'],
        ['staff_provisionings', 'recipient_confirmation', 'varchar'],
        ['staff_provisionings', 'sender_confirmation', 'varchar'],
        ['staff_provisionings', 'staff_signing_public_key', 'varchar'],
        ['devices', 'client_type', null],
        ['devices', 'scope', null],
        ['devices', 'self_recovery_allowed', 'tinyint'],
        ['devices', 'bootstrap_credential_replaced_at', 'varchar'],
        ['device_pairings', 'encrypted_transfer_json', 'longtext'],
        ['device_pairings', 'pairing_mode', 'enum'],
        ['device_pairings', 'target_device_id', 'char'],
        ['device_pairings', 'new_device_signing_public_key', 'varchar'],
        ['device_pairings', 'device_certificate_json', 'varchar'],
        ['device_pairings', 'recovery_approval_json', 'text'],
        ['owner_transfers', 'target_device_id', 'char'],
        ['owner_transfers', 'target_device_name', 'varchar'],
        ['owner_transfers', 'target_signing_key_json', 'text'],
        ['owner_transfers', 'rotation_candidate_json', 'longtext'],
        ['owner_transfers', 'rotation_approval_json', 'longtext'],
        ['owner_transfers', 'rotation_generation', 'bigint'],
        ['owner_transfers', 'joined_by_device_id', 'char'],
        ['owner_transfers', 'recipient_confirmation', 'varchar'],
        ['owner_transfers', 'sender_confirmation', 'varchar'],
        ['user_revocation_state', 'organization_id', 'char'],
        ['user_revocation_state', 'revision', 'bigint'],
        ['user_revocation_state', 'minimum_epoch', 'bigint'],
        ['user_revocation_state', 'row_sha256', 'char'],
        ['vault_recipient_keys', 'device_id', 'char'],
        ['owner_signing_roots', 'organization_id', 'char'],
        ['owner_signing_roots', 'user_id', 'char'],
        ['owner_signing_roots', 'device_id', 'char'],
        ['owner_signing_roots', 'signing_key_id', 'varchar'],
        ['owner_signing_roots', 'public_key_base64url', 'char'],
        ['owner_signing_roots', 'key_generation', 'bigint'],
        ['vault_recipient_keys', 'user_id', 'char'],
        ['vault_recipient_keys', 'organization_id', 'char'],
        ['vault_recipient_keys', 'signing_key_id', 'varchar'],
        ['vault_recipient_keys', 'signing_generation', 'bigint'],
        ['vault_recipient_keys', 'recipient_generation', 'bigint'],
        ['vault_recipient_keys', 'recipient_public_key', 'char'],
        ['vault_recipient_keys', 'signature', 'char'],
        ['vault_rotation_deliveries', 'space_id', 'char'],
        ['vault_rotation_deliveries', 'revision', 'bigint'],
        ['vault_rotation_deliveries', 'device_id', 'char'],
        ['vault_rotation_deliveries', 'recipient_generation', 'bigint'],
        ['vault_rotation_deliveries', 'encrypted_json', 'text'],
        ['vault_rotation_exclusions', 'space_id', 'char'],
        ['vault_rotation_exclusions', 'revision', 'bigint'],
        ['vault_rotation_exclusions', 'device_id', 'char'],
        ['vault_rotation_exclusions', 'excluded_by_device_id', 'char'],
        ['vault_rotation_exclusions', 'excluded_at', 'varchar'],
        ['device_signing_keys', 'device_id', 'char'],
        ['device_signing_keys', 'signing_key_id', 'varchar'],
        ['device_signing_keys', 'key_generation', 'bigint'],
        ['device_signing_keys', 'algorithm', 'varchar'],
        ['device_signing_keys', 'public_key_base64url', 'char'],
        ['device_signing_keys', 'minimum_unlock_epoch', 'bigint'],
        ['device_signing_keys', 'registry_revision', 'bigint'],
        ['device_signing_keys', 'operation_id', 'char'],
        ['device_signing_keys', 'row_sha256', 'char'],
        ['signing_key_revocations', 'organization_id', 'char'],
        ['signing_key_revocations', 'device_id', 'char'],
        ['signing_key_revocations', 'signing_key_id', 'varchar'],
        ['signing_key_revocations', 'revocation_revision', 'bigint'],
        ['signing_key_revocations', 'minimum_epoch', 'bigint'],
        ['signing_key_revocations', 'row_sha256', 'char'],
        ['device_fill_keys', 'device_fill_key_id', 'char'],
        ['device_fill_keys', 'public_key_base64url', 'varchar'],
        ['device_fill_keys', 'operation_id', 'char'],
        ['device_fill_keys', 'signature', 'varchar'],
        ['use_only_trust_registries', 'organization_id', 'char'],
        ['use_only_trust_registries', 'revision', 'bigint'],
        ['use_only_trust_registries', 'iv', 'char'],
        ['use_only_trust_registries', 'ciphertext', 'longtext'],
        ['use_only_shares', 'access_mode', 'enum'],
        ['use_only_shares', 'scope_kind', 'enum'],
        ['use_only_shares', 'revoked_at', 'varchar'],
        ['use_only_catalog_entries', 'entry_ref', 'char'],
        ['use_only_credential_capsules', 'ciphertext', 'longtext'],
        ['use_only_credential_capsules', 'catalog_envelope_json', 'longtext'],
        ['use_only_credential_capsules', 'ciphertext_sha256', 'char'],
        ['use_only_credential_capsules', 'device_fill_key_id', 'char'],
    ];
    $columnQuery = $pdo->prepare('SELECT data_type FROM information_schema.columns
        WHERE table_schema = ? AND table_name = ? AND column_name = ?');
    foreach ($requiredColumns as [$table, $column, $expectedType]) {
        $columnQuery->execute([$database, $table, $column]);
        $actualType = $columnQuery->fetchColumn();
        if (!is_string($actualType) || ($expectedType !== null && strtolower($actualType) !== $expectedType)) {
            throw new RuntimeException("Missing or incompatible column: {$table}.{$column}");
        }
    }

    $nullableQuery = $pdo->prepare('SELECT is_nullable FROM information_schema.columns
        WHERE table_schema = ? AND table_name = ? AND column_name = ?');
    foreach (['new_device_id', 'device_token_hash'] as $column) {
        $nullableQuery->execute([$database, 'device_pairings', $column]);
        if ($nullableQuery->fetchColumn() !== 'YES') {
            throw new RuntimeException("device_pairings.{$column} must remain nullable for current-device reconnection.");
        }
    }

    $indexQuery = $pdo->prepare('SELECT column_name, non_unique FROM information_schema.statistics
        WHERE table_schema = ? AND table_name = ? AND index_name = ? ORDER BY seq_in_index');
    $indexQuery->execute([$database, 'devices', 'devices_user_device']);
    $deviceIdentityIndex = array_map(static fn(array $row): array => [
        (string)$row['column_name'], (int)$row['non_unique'],
    ], $indexQuery->fetchAll());
    if ($deviceIdentityIndex !== [['user_id', 0], ['device_id', 0]]) {
        throw new RuntimeException('Missing composite device identity index.');
    }
    foreach ([
        ['device_signing_keys_signing_key', 'signing_key_id'],
        ['device_signing_keys_operation', 'operation_id'],
    ] as [$indexName, $columnName]) {
        $indexQuery->execute([$database, 'device_signing_keys', $indexName]);
        $rows = array_map(static fn(array $row): array => [
            (string)$row['column_name'], (int)$row['non_unique'],
        ], $indexQuery->fetchAll());
        if ($rows !== [[$columnName, 0]]) throw new RuntimeException("Missing unique {$indexName} index.");
    }

    fwrite(STDOUT, "Key Vault schema check completed.\n");
} catch (Throwable $error) {
    fwrite(STDERR, "Key Vault schema check failed. The live application was not verified for this release.\n" .
        Database::failureReason($error) . "\n");
    exit(1);
}
