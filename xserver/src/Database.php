<?php
declare(strict_types=1);

namespace KeyVault\XServer;

use PDO;
use PDOException;
use RuntimeException;
use Throwable;

final class Database
{
    /** §25.10.14 use_only tables. SQL lives in Application; this is the install set. */
    public const USE_ONLY_TABLES = [
        'device_fill_keys',
        'use_only_trust_registries',
        'use_only_shares',
        'use_only_catalog_entries',
        'use_only_credential_capsules',
    ];

    public PDO $pdo;

    public function __construct(Config $config)
    {
        $this->pdo = new PDO($config->dsn, $config->databaseUser, $config->databasePassword, [
            PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
            PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
            PDO::ATTR_EMULATE_PREPARES => false,
            PDO::ATTR_STRINGIFY_FETCHES => false,
        ]);
        $this->pdo->exec("SET time_zone = '+00:00'");
    }

    /** Why schema.sql cannot run on this server (the text of SELECT VERSION()), or null when it can. */
    public static function unsupportedVersion(string $version): ?string
    {
        if (str_contains($version, 'MariaDB') && version_compare(explode('-', $version)[0], '10.2.3', '>=')) return null;
        return "MariaDB 10.2.3 or later is required; this database server is {$version}. MySQL is not supported.";
    }

    /** For command-line tools: this application's own messages, but only the codes of a database error. */
    public static function failureReason(Throwable $error): string
    {
        if ($error instanceof RuntimeException && !$error instanceof PDOException) return $error->getMessage();
        return self::failureOrigin($error);
    }

    /** For logs: what failed and where, without the message, which can contain SQL, values or credentials. */
    public static function failureOrigin(Throwable $error): string
    {
        $codes = $error instanceof PDOException
            ? ' SQLSTATE ' . ($error->errorInfo[0] ?? 'unknown') . ' (' . ($error->errorInfo[1] ?? $error->getCode()) . ')' : '';
        return $error::class . $codes . ' at ' . basename($error->getFile()) . ':' . $error->getLine();
    }

    /** @return array{revision:int,hash:string}|null */
    public function lockRevocationHistoryHead(string $organizationId): ?array
    {
        if (!$this->pdo->inTransaction()) throw new \LogicException('REVOCATION_HISTORY_TRANSACTION_REQUIRED');
        // Serialize the first writes of an organization even while its history is still empty.
        $organization = $this->pdo->prepare('SELECT organization_id FROM organizations WHERE organization_id = ? FOR UPDATE');
        $organization->execute([$organizationId]);
        if ($organization->fetchColumn() === false) throw new ApiException(404, 'NOT_FOUND', 'Organization not found');
        $history = $this->pdo->prepare('SELECT revision, record_sha256 FROM revocation_history
            WHERE organization_id = ? ORDER BY revision DESC LIMIT 1 FOR UPDATE');
        $history->execute([$organizationId]);
        $current = $history->fetch();
        return $current ? ['revision' => (int)$current['revision'], 'hash' => $current['record_sha256']] : null;
    }

    /** Uses the signing key checked earlier and appends to history in the same transaction as the revocation
     * update. */
    public function appendRevocationHistory(string $organizationId, int $previousRevision, string $previousHash,
        string $payload, string $signature, string $trustedPublicKey): array
    {
        $current = $this->lockRevocationHistoryHead($organizationId);
        $revision = $previousRevision + 1;
        if ($revision > 9007199254740991 || $previousRevision !== ($current['revision'] ?? 0) ||
            $previousHash !== ($current['hash'] ?? str_repeat('0', 64))) {
            throw new ApiException(409, 'REVOCATION_HISTORY_LINK_INVALID', 'The record does not follow the current history');
        }
        $fields = json_decode($payload, true);
        if (!is_array($fields) || !array_is_list($fields) || count($fields) !== (in_array($fields[9] ?? null, ['signing-key-revoke', 'owner-transfer', 'owner-recovery-key', 'owner-recover', 'staff-grant'], true) ? 14 : 13) ||
            $fields[0] !== 'key-vault/revocation-history/v1' || $fields[1] !== $organizationId ||
            $fields[2] !== $previousRevision || $fields[3] !== $previousHash || $fields[4] !== $revision ||
            ($fields[9] === 'checkpoint') !== ($revision === 1)) {
            throw new ApiException(400, 'REVOCATION_HISTORY_RECORD_INVALID', 'The history record is invalid');
        }
        if (!Security::verifyEd25519($payload, $signature, $trustedPublicKey)) {
            throw new ApiException(403, 'REVOCATION_HISTORY_SIGNATURE_INVALID', 'The trusted device must sign the history record');
        }
        $hash = hash('sha256', $payload);
        $insert = $this->pdo->prepare('INSERT INTO revocation_history
            (organization_id, revision, record_sha256, payload_json, signature) VALUES (?, ?, ?, ?, ?)');
        $insert->execute([$organizationId, $revision, $hash, $payload, $signature]);
        return ['revision' => $revision, 'hash' => $hash];
    }

    /** @template T @param callable():T $action @return T */
    public function transaction(callable $action): mixed
    {
        $this->pdo->beginTransaction();
        try {
            $result = $action();
            $this->pdo->commit();
            return $result;
        } catch (Throwable $error) {
            if ($this->pdo->inTransaction()) $this->pdo->rollBack();
            throw $error;
        }
    }
}
