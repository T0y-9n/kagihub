<?php
declare(strict_types=1);

namespace KeyVault\XServer;

final class VaultRotationProof
{
    /** Rebuild the signed record from the exact state the transaction is about to publish. */
    public static function verify(array $record, mixed $signature, string $trustedPublicKey): void
    {
        self::verifyBytes(self::recordBytes($record), $signature, $trustedPublicKey);
    }

    public static function verifyBytes(string $bytes, mixed $signature, string $trustedPublicKey): void
    {
        if (!Security::verifyEd25519($bytes, $signature, $trustedPublicKey)) {
            throw new ApiException(403, 'INVALID_ROTATION_SIGNATURE', 'The verified Owner key must sign the exact rotation');
        }
    }

    public static function approvalBytes(array $approval): string
    {
        $fields = static fn(array $signer): array => [
            $signer['ownerUserId'], $signer['deviceId'], $signer['keyId'], $signer['generation'], $signer['publicKey'],
        ];
        return json_encode([
            'key-vault/owner-rotation-approval/v1', $approval['organizationId'], $approval['transferId'],
            $fields($approval['from']), $fields($approval['to']), $approval['rotationDigest'],
        ], JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR);
    }

    public static function digest(array $value): string
    {
        return Security::sha256Base64Url(Validator::canonicalJsonValue($value));
    }

    public static function recordBytes(array $record): string
    {
        $spaces = $record['spaces'];
        usort($spaces, static fn(array $left, array $right): int => strcmp($left['spaceId'], $right['spaceId']));
        $groups = [];
        foreach ($spaces as $space) {
            $deliveries = $space['deliveries'];
            usort($deliveries, static fn(array $left, array $right): int => strcmp($left[1], $right[1]));
            $excluded = $space['excludedDeviceIds'];
            sort($excluded, SORT_STRING);
            $groups[] = [$space['spaceId'], $space['body'], $deliveries, $excluded];
        }
        $signer = $record['signer'];
        return json_encode([
            'key-vault/vault-rotation-record/v1', $record['operationId'], $record['organizationId'],
            [$signer['deviceId'], $signer['keyId'], $signer['generation']], $record['management'], $record['trust'], $groups,
        ], JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR);
    }
}
