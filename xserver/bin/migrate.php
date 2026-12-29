<?php
declare(strict_types=1);

use KeyVault\XServer\Config;
use KeyVault\XServer\Database;

require dirname(__DIR__) . '/src/autoload.php';

if (PHP_SAPI !== 'cli') {
    fwrite(STDERR, "This migration can only run from the command line.\n");
    exit(1);
}

$rowHash = static fn(array $values): string => hash('sha256', json_encode(
    $values, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR));

try {
    $pdo = (new Database(Config::load()))->pdo;
    $lock = $pdo->query("SELECT GET_LOCK('key-vault-schema-migrate-v1', 10)")->fetchColumn();
    if ((int)$lock !== 1) throw new RuntimeException('Could not acquire the migration lock.');
    try {
        $pdo->exec("ALTER TABLE devices
            ADD COLUMN IF NOT EXISTS client_type ENUM('iphone', 'ipad', 'android', 'desktop', 'browser')
            NOT NULL DEFAULT 'desktop' AFTER name");
        $pdo->exec("ALTER TABLE devices
            ADD COLUMN IF NOT EXISTS scope ENUM('full', 'mirror-read')
            NOT NULL DEFAULT 'full' AFTER name");
        $pdo->exec("ALTER TABLE devices
            ADD COLUMN IF NOT EXISTS self_recovery_allowed TINYINT UNSIGNED NOT NULL DEFAULT 0,
            ADD COLUMN IF NOT EXISTS bootstrap_credential_replaced_at VARCHAR(32) CHARACTER SET ascii NULL");
        $database = (string)$pdo->query('SELECT DATABASE()')->fetchColumn();
        if ($database === '') throw new RuntimeException('No database is selected.');
        $index = $pdo->prepare('SELECT column_name, non_unique FROM information_schema.statistics
            WHERE table_schema = ? AND table_name = ? AND index_name = ? ORDER BY seq_in_index');
        $index->execute([$database, 'devices', 'devices_user_device']);
        $deviceIdentityIndex = $index->fetchAll();
        if ($deviceIdentityIndex === []) {
            $pdo->exec('ALTER TABLE devices ADD UNIQUE KEY devices_user_device (user_id, device_id)');
        } elseif (array_map(static fn(array $row): array => [
            (string)$row['column_name'], (int)$row['non_unique'],
        ], $deviceIdentityIndex) !== [['user_id', 0], ['device_id', 0]]) {
            throw new RuntimeException('Existing devices_user_device index is incompatible.');
        }
        $pdo->exec("CREATE TABLE IF NOT EXISTS revocation_history (
            organization_id CHAR(36) CHARACTER SET ascii NOT NULL,
            revision BIGINT UNSIGNED NOT NULL CHECK (revision BETWEEN 1 AND 9007199254740991),
            record_sha256 CHAR(64) CHARACTER SET ascii NOT NULL,
            payload_json LONGTEXT NOT NULL,
            signature CHAR(86) CHARACTER SET ascii NOT NULL,
            PRIMARY KEY (organization_id, revision),
            CONSTRAINT revocation_history_organization_fk FOREIGN KEY (organization_id)
                REFERENCES organizations(organization_id) ON DELETE CASCADE
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci");
        $pdo->exec("CREATE TABLE IF NOT EXISTS user_revocation_state (
            organization_id CHAR(36) CHARACTER SET ascii NOT NULL,
            user_id CHAR(36) CHARACTER SET ascii PRIMARY KEY,
            revision BIGINT UNSIGNED NOT NULL,
            minimum_epoch BIGINT UNSIGNED NOT NULL,
            updated_at VARCHAR(32) CHARACTER SET ascii NOT NULL,
            row_sha256 CHAR(64) CHARACTER SET ascii NOT NULL,
            KEY user_revocation_state_organization (organization_id),
            CONSTRAINT user_revocation_state_organization_fk FOREIGN KEY (organization_id)
                REFERENCES organizations (organization_id) ON DELETE CASCADE,
            CONSTRAINT user_revocation_state_user_fk FOREIGN KEY (user_id)
                REFERENCES users (user_id) ON DELETE CASCADE
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci");
        $pdo->exec("ALTER TABLE user_revocation_state
            ADD COLUMN IF NOT EXISTS organization_id CHAR(36) CHARACTER SET ascii NULL FIRST,
            ADD COLUMN IF NOT EXISTS row_sha256 CHAR(64) CHARACTER SET ascii NULL AFTER updated_at");
        $stateRows = $pdo->query('SELECT s.user_id, s.organization_id AS stored_organization_id,
            u.organization_id, s.revision, s.minimum_epoch, s.updated_at, s.row_sha256
            FROM user_revocation_state s JOIN users u ON u.user_id = s.user_id')->fetchAll();
        $updateState = $pdo->prepare('UPDATE user_revocation_state SET organization_id = ?, row_sha256 = ? WHERE user_id = ?');
        foreach ($stateRows as $row) {
            if ($row['stored_organization_id'] !== null && $row['stored_organization_id'] !== $row['organization_id']) {
                throw new RuntimeException('Existing revocation state organization is inconsistent.');
            }
            $hash = $rowHash(['user_revocation_state', 1, (string)$row['organization_id'], (string)$row['user_id'],
                (int)$row['revision'], (int)$row['minimum_epoch'], (string)$row['updated_at']]);
            if ($row['row_sha256'] === null) {
                $updateState->execute([$row['organization_id'], $hash, $row['user_id']]);
            } elseif (!hash_equals($hash, (string)$row['row_sha256'])) {
                throw new RuntimeException('Existing revocation state failed integrity verification.');
            }
        }
        $users = $pdo->query('SELECT user_id, organization_id, created_at FROM users')->fetchAll();
        $insertState = $pdo->prepare('INSERT IGNORE INTO user_revocation_state
            (organization_id, user_id, revision, minimum_epoch, updated_at, row_sha256) VALUES (?, ?, 0, 0, ?, ?)');
        foreach ($users as $row) {
            $hash = $rowHash(['user_revocation_state', 1, (string)$row['organization_id'], (string)$row['user_id'],
                0, 0, (string)$row['created_at']]);
            $insertState->execute([$row['organization_id'], $row['user_id'], $row['created_at'], $hash]);
        }
        $pdo->exec('ALTER TABLE user_revocation_state
            MODIFY organization_id CHAR(36) CHARACTER SET ascii NOT NULL,
            MODIFY row_sha256 CHAR(64) CHARACTER SET ascii NOT NULL');
        $pdo->exec("CREATE TABLE IF NOT EXISTS signing_key_revocations (
            organization_id CHAR(36) CHARACTER SET ascii NOT NULL,
            user_id CHAR(36) CHARACTER SET ascii NOT NULL,
            device_id CHAR(36) CHARACTER SET ascii NOT NULL,
            signing_key_id VARCHAR(64) CHARACTER SET ascii NOT NULL,
            revocation_revision BIGINT UNSIGNED NOT NULL,
            minimum_epoch BIGINT UNSIGNED NOT NULL,
            revoked_at VARCHAR(32) CHARACTER SET ascii NOT NULL,
            actor_device_id CHAR(36) CHARACTER SET ascii NOT NULL,
            row_sha256 CHAR(64) CHARACTER SET ascii NOT NULL,
            PRIMARY KEY (user_id, signing_key_id),
            KEY signing_key_revocations_organization (organization_id),
            KEY signing_key_revocations_device (device_id),
            KEY signing_key_revocations_actor (actor_device_id),
            CONSTRAINT signing_key_revocations_organization_fk FOREIGN KEY (organization_id)
                REFERENCES organizations (organization_id) ON DELETE CASCADE,
            CONSTRAINT signing_key_revocations_user_fk FOREIGN KEY (user_id)
                REFERENCES users (user_id) ON DELETE CASCADE,
            CONSTRAINT signing_key_revocations_user_device_fk FOREIGN KEY (user_id, device_id)
                REFERENCES devices (user_id, device_id) ON DELETE CASCADE,
            CONSTRAINT signing_key_revocations_actor_fk FOREIGN KEY (actor_device_id)
                REFERENCES devices (device_id) ON DELETE RESTRICT
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci");
        $pdo->exec("ALTER TABLE signing_key_revocations
            ADD COLUMN IF NOT EXISTS organization_id CHAR(36) CHARACTER SET ascii NULL FIRST,
            ADD COLUMN IF NOT EXISTS row_sha256 CHAR(64) CHARACTER SET ascii NULL AFTER actor_device_id");
        $revocations = $pdo->query('SELECT r.*, u.organization_id AS expected_organization_id
            FROM signing_key_revocations r JOIN users u ON u.user_id = r.user_id')->fetchAll();
        $updateRevocation = $pdo->prepare('UPDATE signing_key_revocations
            SET organization_id = ?, row_sha256 = ? WHERE user_id = ? AND signing_key_id = ?');
        foreach ($revocations as $row) {
            $organizationId = (string)$row['expected_organization_id'];
            if ($row['organization_id'] !== null && $row['organization_id'] !== $organizationId) {
                throw new RuntimeException('Existing signing revocation organization is inconsistent.');
            }
            $hash = $rowHash(['signing_key_revocations', 1, $organizationId, (string)$row['user_id'],
                (string)$row['device_id'], (string)$row['signing_key_id'], (int)$row['revocation_revision'],
                (int)$row['minimum_epoch'], (string)$row['revoked_at'], (string)$row['actor_device_id']]);
            if ($row['row_sha256'] === null) {
                $updateRevocation->execute([$organizationId, $hash, $row['user_id'], $row['signing_key_id']]);
            } elseif (!hash_equals($hash, (string)$row['row_sha256'])) {
                throw new RuntimeException('Existing signing revocation failed integrity verification.');
            }
        }
        $pdo->exec('ALTER TABLE signing_key_revocations
            MODIFY organization_id CHAR(36) CHARACTER SET ascii NOT NULL,
            MODIFY row_sha256 CHAR(64) CHARACTER SET ascii NOT NULL');
        $pdo->exec("CREATE TABLE IF NOT EXISTS device_signing_keys (
            organization_id CHAR(36) CHARACTER SET ascii NOT NULL,
            user_id CHAR(36) CHARACTER SET ascii NOT NULL,
            device_id CHAR(36) CHARACTER SET ascii PRIMARY KEY,
            signing_key_id VARCHAR(64) CHARACTER SET ascii NOT NULL,
            key_generation BIGINT UNSIGNED NOT NULL,
            algorithm VARCHAR(16) CHARACTER SET ascii NOT NULL,
            public_key_base64url CHAR(43) CHARACTER SET ascii NOT NULL,
            minimum_unlock_epoch BIGINT UNSIGNED NOT NULL,
            registry_revision BIGINT UNSIGNED NOT NULL,
            operation_id CHAR(36) CHARACTER SET ascii NOT NULL,
            created_at VARCHAR(32) CHARACTER SET ascii NOT NULL,
            updated_at VARCHAR(32) CHARACTER SET ascii NOT NULL,
            row_sha256 CHAR(64) CHARACTER SET ascii NOT NULL,
            UNIQUE KEY device_signing_keys_signing_key (signing_key_id),
            UNIQUE KEY device_signing_keys_operation (operation_id),
            KEY device_signing_keys_organization (organization_id),
            KEY device_signing_keys_user (user_id),
            CONSTRAINT device_signing_keys_organization_fk FOREIGN KEY (organization_id)
                REFERENCES organizations (organization_id) ON DELETE CASCADE,
            CONSTRAINT device_signing_keys_user_fk FOREIGN KEY (user_id)
                REFERENCES users (user_id) ON DELETE CASCADE,
            CONSTRAINT device_signing_keys_user_device_fk FOREIGN KEY (user_id, device_id)
                REFERENCES devices (user_id, device_id) ON DELETE CASCADE
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci");
        $signingKeys = $pdo->query('SELECT k.*, u.organization_id AS expected_organization_id,
            d.user_id AS expected_user_id FROM device_signing_keys k
            JOIN users u ON u.user_id = k.user_id JOIN devices d ON d.device_id = k.device_id')->fetchAll();
        foreach ($signingKeys as $row) {
            if ($row['organization_id'] !== $row['expected_organization_id'] ||
                $row['user_id'] !== $row['expected_user_id']) {
                throw new RuntimeException('Existing device signing key identity is inconsistent.');
            }
            $hash = $rowHash(['device_signing_keys', 1, (string)$row['organization_id'], (string)$row['user_id'],
                (string)$row['device_id'], (string)$row['signing_key_id'], (int)$row['key_generation'],
                (string)$row['algorithm'], (string)$row['public_key_base64url'], (int)$row['minimum_unlock_epoch'],
                (int)$row['registry_revision'], (string)$row['operation_id'], (string)$row['created_at'],
                (string)$row['updated_at']]);
            if (!hash_equals($hash, (string)$row['row_sha256'])) {
                throw new RuntimeException('Existing device signing key failed integrity verification.');
            }
        }
        $pdo->exec("CREATE TABLE IF NOT EXISTS owner_signing_roots (
            organization_id CHAR(36) CHARACTER SET ascii PRIMARY KEY,
            user_id CHAR(36) CHARACTER SET ascii NOT NULL,
            device_id CHAR(36) CHARACTER SET ascii NOT NULL,
            signing_key_id VARCHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
            public_key_base64url CHAR(43) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
            key_generation BIGINT UNSIGNED NOT NULL CHECK (key_generation = 1),
            CONSTRAINT owner_signing_roots_organization_fk FOREIGN KEY (organization_id)
                REFERENCES organizations (organization_id) ON DELETE CASCADE,
            CONSTRAINT owner_signing_roots_device_fk FOREIGN KEY (user_id, device_id)
                REFERENCES devices (user_id, device_id)
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci");
        $pdo->exec("CREATE TABLE IF NOT EXISTS vault_recipient_keys (
            device_id CHAR(36) CHARACTER SET ascii PRIMARY KEY,
            user_id CHAR(36) CHARACTER SET ascii NOT NULL,
            organization_id CHAR(36) CHARACTER SET ascii NOT NULL,
            signing_key_id VARCHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
            signing_generation BIGINT UNSIGNED NOT NULL,
            recipient_generation BIGINT UNSIGNED NOT NULL,
            recipient_public_key CHAR(87) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
            signature CHAR(86) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
            KEY vault_recipient_keys_organization (organization_id),
            CONSTRAINT vault_recipient_keys_organization_fk FOREIGN KEY (organization_id)
                REFERENCES organizations (organization_id) ON DELETE CASCADE,
            CONSTRAINT vault_recipient_keys_user_device_fk FOREIGN KEY (user_id, device_id)
                REFERENCES devices (user_id, device_id) ON DELETE CASCADE
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci");
        $pdo->exec("CREATE TABLE IF NOT EXISTS vault_rotation_operations (
            organization_id CHAR(36) CHARACTER SET ascii NOT NULL,
            operation_id CHAR(36) CHARACTER SET ascii NOT NULL,
            device_id CHAR(36) CHARACTER SET ascii NOT NULL,
            request_hash CHAR(43) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
            record_json LONGTEXT NOT NULL,
            signature CHAR(86) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
            PRIMARY KEY (organization_id, operation_id),
            CONSTRAINT vault_rotation_operations_org_fk FOREIGN KEY (organization_id)
                REFERENCES organizations (organization_id) ON DELETE CASCADE
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci");
        $pdo->exec("CREATE TABLE IF NOT EXISTS vault_rotation_snapshots (
            space_id CHAR(36) CHARACTER SET ascii PRIMARY KEY,
            organization_id CHAR(36) CHARACTER SET ascii NOT NULL,
            operation_id CHAR(36) CHARACTER SET ascii NOT NULL,
            revision BIGINT UNSIGNED NOT NULL,
            envelope_json LONGTEXT NOT NULL,
            CONSTRAINT vault_rotation_snapshots_space_fk FOREIGN KEY (space_id)
                REFERENCES spaces (space_id) ON DELETE CASCADE,
            CONSTRAINT vault_rotation_snapshots_operation_fk FOREIGN KEY (organization_id, operation_id)
                REFERENCES vault_rotation_operations (organization_id, operation_id) ON DELETE CASCADE
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci");
        $pdo->exec("CREATE TABLE IF NOT EXISTS vault_rotation_deliveries (
            space_id CHAR(36) CHARACTER SET ascii NOT NULL,
            revision BIGINT UNSIGNED NOT NULL,
            device_id CHAR(36) CHARACTER SET ascii NOT NULL,
            recipient_generation BIGINT UNSIGNED NOT NULL,
            encrypted_json TEXT NOT NULL,
            PRIMARY KEY (space_id, device_id),
            CONSTRAINT vault_rotation_deliveries_space_fk FOREIGN KEY (space_id)
                REFERENCES spaces (space_id) ON DELETE CASCADE,
            CONSTRAINT vault_rotation_deliveries_device_fk FOREIGN KEY (device_id)
                REFERENCES devices (device_id) ON DELETE CASCADE
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci");
        $pdo->exec("CREATE TABLE IF NOT EXISTS vault_rotation_exclusions (
            space_id CHAR(36) CHARACTER SET ascii NOT NULL,
            revision BIGINT UNSIGNED NOT NULL,
            device_id CHAR(36) CHARACTER SET ascii NOT NULL,
            excluded_by_device_id CHAR(36) CHARACTER SET ascii NOT NULL,
            excluded_at VARCHAR(32) CHARACTER SET ascii NOT NULL,
            PRIMARY KEY (space_id, revision, device_id),
            CONSTRAINT vault_rotation_exclusions_space_fk FOREIGN KEY (space_id)
                REFERENCES spaces (space_id) ON DELETE CASCADE
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci");
        $pdo->exec("CREATE TABLE IF NOT EXISTS device_pairings (
            pairing_id CHAR(36) CHARACTER SET ascii PRIMARY KEY,
            organization_id CHAR(36) CHARACTER SET ascii NOT NULL,
            user_id CHAR(36) CHARACTER SET ascii NOT NULL,
            initiated_by_device_id CHAR(36) CHARACTER SET ascii NOT NULL,
            pairing_mode ENUM('new-device', 'reconnect-current') NOT NULL DEFAULT 'new-device',
            target_device_id CHAR(36) CHARACTER SET ascii NULL,
            code_hash BINARY(32) NOT NULL UNIQUE,
            state ENUM('pending', 'joined', 'approved', 'completed', 'cancelled', 'expired') NOT NULL,
            new_device_id CHAR(36) CHARACTER SET ascii NULL UNIQUE,
            new_device_name VARCHAR(128) NULL,
            client_type ENUM('iphone', 'ipad', 'android', 'desktop', 'browser') NULL,
            new_device_public_key VARCHAR(128) CHARACTER SET ascii NULL,
            approver_public_key VARCHAR(128) CHARACTER SET ascii NULL,
            encrypted_transfer_json LONGTEXT NULL,
            device_token_hash BINARY(32) NULL UNIQUE,
            expires_at VARCHAR(32) CHARACTER SET ascii NOT NULL,
            created_at VARCHAR(32) CHARACTER SET ascii NOT NULL,
            joined_at VARCHAR(32) CHARACTER SET ascii NULL,
            approved_at VARCHAR(32) CHARACTER SET ascii NULL,
            completed_at VARCHAR(32) CHARACTER SET ascii NULL,
            KEY pairings_user_state (user_id, state, expires_at),
            CONSTRAINT pairings_organization_fk FOREIGN KEY (organization_id)
                REFERENCES organizations (organization_id) ON DELETE CASCADE,
            CONSTRAINT pairings_user_fk FOREIGN KEY (user_id)
                REFERENCES users (user_id) ON DELETE CASCADE,
            CONSTRAINT pairings_initiator_fk FOREIGN KEY (initiated_by_device_id)
                REFERENCES devices (device_id) ON DELETE CASCADE,
            CONSTRAINT pairings_target_device_fk FOREIGN KEY (target_device_id)
                REFERENCES devices (device_id) ON DELETE CASCADE
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci");
        $pdo->exec("ALTER TABLE device_pairings
            ADD COLUMN IF NOT EXISTS pairing_mode ENUM('new-device', 'reconnect-current') NOT NULL DEFAULT 'new-device' AFTER initiated_by_device_id,
            ADD COLUMN IF NOT EXISTS target_device_id CHAR(36) CHARACTER SET ascii NULL AFTER pairing_mode,
            ADD COLUMN IF NOT EXISTS sender_public_key VARCHAR(87) CHARACTER SET ascii COLLATE ascii_bin NULL,
            ADD COLUMN IF NOT EXISTS new_device_signing_public_key VARCHAR(43) CHARACTER SET ascii COLLATE ascii_bin NULL,
            ADD COLUMN IF NOT EXISTS device_certificate_json VARCHAR(160) CHARACTER SET ascii COLLATE ascii_bin NULL,
            ADD COLUMN IF NOT EXISTS recovery_approval_json TEXT CHARACTER SET ascii COLLATE ascii_bin NULL,
            ADD COLUMN IF NOT EXISTS recipient_confirmation VARCHAR(43) CHARACTER SET ascii COLLATE ascii_bin NULL,
            ADD COLUMN IF NOT EXISTS sender_confirmation VARCHAR(43) CHARACTER SET ascii COLLATE ascii_bin NULL,
            MODIFY encrypted_transfer_json LONGTEXT NULL");
        $pdo->exec("CREATE TABLE IF NOT EXISTS staff_provisionings (
            invitation_id CHAR(36) CHARACTER SET ascii PRIMARY KEY,
            organization_id CHAR(36) CHARACTER SET ascii NOT NULL,
            user_id CHAR(36) CHARACTER SET ascii NOT NULL,
            state ENUM('key-ready','owner-provisioned','staff-wrapped','activated','cancelled','expired') NOT NULL,
            device_id CHAR(36) CHARACTER SET ascii NOT NULL UNIQUE,
            device_name VARCHAR(128) NOT NULL,
            client_type ENUM('iphone','ipad','android','desktop','browser') NOT NULL,
            staff_public_key VARCHAR(128) CHARACTER SET ascii NOT NULL,
            owner_public_key VARCHAR(128) CHARACTER SET ascii NULL,
            provisioning_token_hash BINARY(32) NOT NULL UNIQUE,
            encrypted_owner_bundle_json LONGTEXT NULL,
            shared_space_id CHAR(36) CHARACTER SET ascii NULL,
            expected_shared_revision BIGINT UNSIGNED NULL,
            personal_space_id CHAR(36) CHARACTER SET ascii NULL UNIQUE,
            personal_management_wrap_json TEXT NULL,
            shared_envelope_json LONGTEXT NULL,
            personal_envelope_json LONGTEXT NULL,
            expires_at VARCHAR(32) CHARACTER SET ascii NOT NULL,
            created_at VARCHAR(32) CHARACTER SET ascii NOT NULL,
            owner_provisioned_at VARCHAR(32) CHARACTER SET ascii NULL,
            staff_wrapped_at VARCHAR(32) CHARACTER SET ascii NULL,
            activated_at VARCHAR(32) CHARACTER SET ascii NULL,
            KEY staff_provisioning_state (organization_id,state,expires_at),
            CONSTRAINT staff_provisioning_invitation_fk FOREIGN KEY (invitation_id) REFERENCES invitations(invitation_id) ON DELETE CASCADE,
            CONSTRAINT staff_provisioning_organization_fk FOREIGN KEY (organization_id) REFERENCES organizations(organization_id) ON DELETE CASCADE,
            CONSTRAINT staff_provisioning_user_fk FOREIGN KEY (user_id) REFERENCES users(user_id) ON DELETE CASCADE
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci");
        $pdo->exec("ALTER TABLE invitations
            ADD COLUMN IF NOT EXISTS staff_protocol_version TINYINT UNSIGNED NOT NULL DEFAULT 1");
        $pdo->exec("ALTER TABLE staff_provisionings
            ADD COLUMN IF NOT EXISTS staff_signing_public_key VARCHAR(43) CHARACTER SET ascii COLLATE ascii_bin NULL,
            ADD COLUMN IF NOT EXISTS recipient_confirmation VARCHAR(43) CHARACTER SET ascii COLLATE ascii_bin NULL,
            ADD COLUMN IF NOT EXISTS sender_confirmation VARCHAR(43) CHARACTER SET ascii COLLATE ascii_bin NULL");
        $pdo->exec("CREATE TABLE IF NOT EXISTS owner_transfers (
            transfer_id CHAR(36) CHARACTER SET ascii PRIMARY KEY,
            organization_id CHAR(36) CHARACTER SET ascii NOT NULL,
            old_owner_user_id CHAR(36) CHARACTER SET ascii NOT NULL,
            target_user_id CHAR(36) CHARACTER SET ascii NOT NULL,
            initiated_by_device_id CHAR(36) CHARACTER SET ascii NOT NULL,
            code_hash BINARY(32) NOT NULL UNIQUE,
            state ENUM('pending','target-ready','owner-provisioned','target-wrapped','completed','cancelled','expired') NOT NULL,
            target_public_key VARCHAR(128) CHARACTER SET ascii NULL,
            owner_public_key VARCHAR(128) CHARACTER SET ascii NULL,
            encrypted_owner_bundle_json LONGTEXT NULL,
            wrapped_management_key_json TEXT NULL,
            expires_at VARCHAR(32) CHARACTER SET ascii NOT NULL,
            created_at VARCHAR(32) CHARACTER SET ascii NOT NULL,
            target_ready_at VARCHAR(32) CHARACTER SET ascii NULL,
            owner_provisioned_at VARCHAR(32) CHARACTER SET ascii NULL,
            target_wrapped_at VARCHAR(32) CHARACTER SET ascii NULL,
            completed_at VARCHAR(32) CHARACTER SET ascii NULL,
            KEY owner_transfer_state (organization_id,state,expires_at),
            CONSTRAINT owner_transfer_organization_fk FOREIGN KEY (organization_id) REFERENCES organizations(organization_id) ON DELETE CASCADE,
            CONSTRAINT owner_transfer_old_user_fk FOREIGN KEY (old_owner_user_id) REFERENCES users(user_id),
            CONSTRAINT owner_transfer_target_user_fk FOREIGN KEY (target_user_id) REFERENCES users(user_id),
            CONSTRAINT owner_transfer_device_fk FOREIGN KEY (initiated_by_device_id) REFERENCES devices(device_id)
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci");
        $pdo->exec("ALTER TABLE owner_transfers
            ADD COLUMN IF NOT EXISTS target_device_id CHAR(36) CHARACTER SET ascii NULL,
            ADD COLUMN IF NOT EXISTS target_device_name VARCHAR(128) NULL,
            ADD COLUMN IF NOT EXISTS target_signing_key_json TEXT NULL,
            ADD COLUMN IF NOT EXISTS rotation_candidate_json LONGTEXT NULL,
            ADD COLUMN IF NOT EXISTS rotation_approval_json LONGTEXT NULL,
            ADD COLUMN IF NOT EXISTS rotation_generation BIGINT UNSIGNED NULL,
            ADD COLUMN IF NOT EXISTS joined_by_device_id CHAR(36) CHARACTER SET ascii NULL,
            ADD COLUMN IF NOT EXISTS recipient_confirmation VARCHAR(43) CHARACTER SET ascii COLLATE ascii_bin NULL,
            ADD COLUMN IF NOT EXISTS sender_confirmation VARCHAR(43) CHARACTER SET ascii COLLATE ascii_bin NULL");
        $pdo->exec("CREATE TABLE IF NOT EXISTS pending_shared_key_rotations (
            space_id CHAR(36) CHARACTER SET ascii PRIMARY KEY,
            operation_id CHAR(36) CHARACTER SET ascii NOT NULL,
            revision BIGINT UNSIGNED NOT NULL,
            KEY pending_shared_key_rotations_by_operation (operation_id),
            CONSTRAINT pending_shared_key_rotations_space_fk FOREIGN KEY (space_id)
                REFERENCES spaces (space_id) ON DELETE CASCADE
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci");
        $pdo->exec("CREATE TABLE IF NOT EXISTS staff_key_rotation_snapshots (
            space_id CHAR(36) CHARACTER SET ascii PRIMARY KEY,
            organization_id CHAR(36) CHARACTER SET ascii NOT NULL,
            operation_id CHAR(36) CHARACTER SET ascii NOT NULL,
            revision BIGINT UNSIGNED NOT NULL,
            envelope_json LONGTEXT NOT NULL,
            CONSTRAINT staff_key_rotation_snapshots_space_fk FOREIGN KEY (space_id)
                REFERENCES spaces (space_id) ON DELETE CASCADE,
            CONSTRAINT staff_key_rotation_snapshots_operation_fk FOREIGN KEY (organization_id, operation_id)
                REFERENCES vault_rotation_operations (organization_id, operation_id) ON DELETE CASCADE
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci");
        $pdo->exec("CREATE TABLE IF NOT EXISTS staff_key_rotation_deliveries (
            space_id CHAR(36) CHARACTER SET ascii NOT NULL,
            revision BIGINT UNSIGNED NOT NULL,
            device_id CHAR(36) CHARACTER SET ascii NOT NULL,
            recipient_generation BIGINT UNSIGNED NOT NULL,
            encrypted_json TEXT NOT NULL,
            PRIMARY KEY (space_id, device_id),
            CONSTRAINT staff_key_rotation_deliveries_space_fk FOREIGN KEY (space_id)
                REFERENCES spaces (space_id) ON DELETE CASCADE,
            CONSTRAINT staff_key_rotation_deliveries_device_fk FOREIGN KEY (device_id)
                REFERENCES devices (device_id) ON DELETE CASCADE
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci");
        $pdo->exec("CREATE TABLE IF NOT EXISTS staff_status_events (
            event_id CHAR(36) CHARACTER SET ascii PRIMARY KEY,
            organization_id CHAR(36) CHARACTER SET ascii NOT NULL,
            user_id CHAR(36) CHARACTER SET ascii NOT NULL,
            action ENUM('suspend','reactivate') NOT NULL,
            actor_user_id CHAR(36) CHARACTER SET ascii NOT NULL,
            actor_device_id CHAR(36) CHARACTER SET ascii NOT NULL,
            details_json TEXT NOT NULL,
            created_at VARCHAR(32) CHARACTER SET ascii NOT NULL,
            KEY staff_status_events_by_user (user_id, created_at),
            CONSTRAINT staff_status_events_organization_fk FOREIGN KEY (organization_id) REFERENCES organizations(organization_id) ON DELETE CASCADE,
            CONSTRAINT staff_status_events_user_fk FOREIGN KEY (user_id) REFERENCES users(user_id) ON DELETE CASCADE
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci");
        $pdo->exec("CREATE TABLE IF NOT EXISTS device_fill_keys (
            device_id CHAR(36) CHARACTER SET ascii PRIMARY KEY,
            user_id CHAR(36) CHARACTER SET ascii NOT NULL,
            organization_id CHAR(36) CHARACTER SET ascii NOT NULL,
            device_fill_key_id CHAR(36) CHARACTER SET ascii NOT NULL,
            key_generation BIGINT UNSIGNED NOT NULL,
            algorithm VARCHAR(16) CHARACTER SET ascii NOT NULL,
            public_key_base64url VARCHAR(128) CHARACTER SET ascii NOT NULL,
            operation_id CHAR(36) CHARACTER SET ascii NOT NULL,
            created_at VARCHAR(32) CHARACTER SET ascii NOT NULL,
            updated_at VARCHAR(32) CHARACTER SET ascii NOT NULL,
            revoked_at VARCHAR(32) CHARACTER SET ascii NULL,
            UNIQUE KEY device_fill_keys_key (device_fill_key_id),
            UNIQUE KEY device_fill_keys_operation (operation_id),
            KEY device_fill_keys_user (user_id),
            CONSTRAINT device_fill_keys_organization_fk FOREIGN KEY (organization_id)
                REFERENCES organizations (organization_id) ON DELETE CASCADE,
            CONSTRAINT device_fill_keys_user_fk FOREIGN KEY (user_id)
                REFERENCES users (user_id) ON DELETE CASCADE,
            CONSTRAINT device_fill_keys_user_device_fk FOREIGN KEY (user_id, device_id)
                REFERENCES devices (user_id, device_id) ON DELETE CASCADE
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci");
        $pdo->exec("ALTER TABLE device_fill_keys
            ADD COLUMN IF NOT EXISTS signature VARCHAR(86) CHARACTER SET ascii COLLATE ascii_bin NULL");
        $pdo->exec("CREATE TABLE IF NOT EXISTS use_only_trust_registries (
            organization_id CHAR(36) CHARACTER SET ascii PRIMARY KEY,
            revision BIGINT UNSIGNED NOT NULL,
            iv CHAR(16) CHARACTER SET ascii NOT NULL,
            ciphertext LONGTEXT CHARACTER SET ascii NOT NULL,
            CONSTRAINT use_only_trust_organization_fk FOREIGN KEY (organization_id)
                REFERENCES organizations (organization_id) ON DELETE CASCADE
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci");
        $pdo->exec("CREATE TABLE IF NOT EXISTS use_only_shares (
            share_id CHAR(36) CHARACTER SET ascii PRIMARY KEY,
            organization_id CHAR(36) CHARACTER SET ascii NOT NULL,
            owner_user_id CHAR(36) CHARACTER SET ascii NOT NULL,
            recipient_user_id CHAR(36) CHARACTER SET ascii NOT NULL,
            scope_kind ENUM('entry', 'folder', 'space') NOT NULL,
            scope_root_id VARCHAR(128) CHARACTER SET ascii NOT NULL,
            access_mode ENUM('use_only') NOT NULL,
            schema_version TINYINT UNSIGNED NOT NULL,
            created_at VARCHAR(32) CHARACTER SET ascii NOT NULL,
            revoked_at VARCHAR(32) CHARACTER SET ascii NULL,
            revision BIGINT UNSIGNED NOT NULL,
            created_by_device_id CHAR(36) CHARACTER SET ascii NOT NULL,
            KEY use_only_shares_owner (owner_user_id, revoked_at),
            KEY use_only_shares_recipient (recipient_user_id, revoked_at),
            CONSTRAINT use_only_shares_organization_fk FOREIGN KEY (organization_id)
                REFERENCES organizations (organization_id) ON DELETE CASCADE,
            CONSTRAINT use_only_shares_owner_fk FOREIGN KEY (owner_user_id)
                REFERENCES users (user_id) ON DELETE RESTRICT,
            CONSTRAINT use_only_shares_recipient_fk FOREIGN KEY (recipient_user_id)
                REFERENCES users (user_id) ON DELETE RESTRICT,
            CONSTRAINT use_only_shares_device_fk FOREIGN KEY (created_by_device_id)
                REFERENCES devices (device_id) ON DELETE RESTRICT
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci");
        $pdo->exec("CREATE TABLE IF NOT EXISTS use_only_catalog_entries (
            share_id CHAR(36) CHARACTER SET ascii NOT NULL,
            entry_ref CHAR(36) CHARACTER SET ascii NOT NULL,
            schema_version TINYINT UNSIGNED NOT NULL,
            display_title VARCHAR(256) NOT NULL DEFAULT '',
            category_path VARCHAR(512) NOT NULL DEFAULT '',
            allowed_origins_json TEXT NOT NULL DEFAULT ('[]'),
            access_mode ENUM('use_only') NOT NULL,
            usable TINYINT(1) NOT NULL,
            revision BIGINT UNSIGNED NOT NULL,
            PRIMARY KEY (share_id, entry_ref),
            CONSTRAINT use_only_catalog_share_fk FOREIGN KEY (share_id)
                REFERENCES use_only_shares (share_id) ON DELETE CASCADE
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci");
        $legacyCatalogColumns = (int)$pdo->query("SELECT COUNT(*) FROM information_schema.COLUMNS
            WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'use_only_catalog_entries'
            AND COLUMN_NAME IN ('display_title', 'category_path', 'allowed_origins_json')")->fetchColumn();
        if ($legacyCatalogColumns === 3) {
            $pdo->exec("ALTER TABLE use_only_catalog_entries
                ALTER COLUMN display_title SET DEFAULT '',
                ALTER COLUMN category_path SET DEFAULT '',
                ALTER COLUMN allowed_origins_json SET DEFAULT ('[]')");
        } elseif ($legacyCatalogColumns !== 0) {
            throw new RuntimeException('Legacy catalog columns are incomplete.');
        }
        $pdo->exec("CREATE TABLE IF NOT EXISTS use_only_credential_capsules (
            share_id CHAR(36) CHARACTER SET ascii NOT NULL,
            entry_ref CHAR(36) CHARACTER SET ascii NOT NULL,
            recipient_device_id CHAR(36) CHARACTER SET ascii NOT NULL,
            device_fill_key_id CHAR(36) CHARACTER SET ascii NOT NULL,
            schema_version TINYINT UNSIGNED NOT NULL,
            capsule_revision BIGINT UNSIGNED NOT NULL,
            algorithm VARCHAR(64) CHARACTER SET ascii NOT NULL,
            sender_public_key VARCHAR(128) CHARACTER SET ascii NOT NULL,
            salt VARCHAR(64) CHARACTER SET ascii NOT NULL,
            nonce VARCHAR(32) CHARACTER SET ascii NOT NULL,
            ciphertext LONGTEXT NOT NULL,
            ciphertext_sha256 CHAR(64) CHARACTER SET ascii NOT NULL,
            catalog_envelope_json LONGTEXT NULL,
            PRIMARY KEY (share_id, entry_ref, recipient_device_id),
            KEY use_only_capsules_device (recipient_device_id),
            CONSTRAINT use_only_capsules_share_fk FOREIGN KEY (share_id)
                REFERENCES use_only_shares (share_id) ON DELETE CASCADE,
            CONSTRAINT use_only_capsules_device_fk FOREIGN KEY (recipient_device_id)
                REFERENCES devices (device_id) ON DELETE CASCADE
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci");
        $catalogColumns = $pdo->query("SELECT COLUMN_NAME FROM information_schema.COLUMNS
            WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'use_only_credential_capsules'
            AND COLUMN_NAME = 'catalog_envelope_json'");
        if ($catalogColumns->fetch() === false) {
            $pdo->exec("ALTER TABLE use_only_credential_capsules ADD COLUMN catalog_envelope_json LONGTEXT NULL");
        }
    } finally {
        $pdo->query("SELECT RELEASE_LOCK('key-vault-schema-migrate-v1')");
    }
    fwrite(STDOUT, "Key Vault schema migration completed.\n");
} catch (Throwable $error) {
    fwrite(STDERR, "Key Vault schema migration failed. Check the private configuration and database privileges.\n" .
        Database::failureReason($error) . "\n");
    exit(1);
}
