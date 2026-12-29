<?php
declare(strict_types=1);

namespace KeyVault\XServer;

final class VaultRecipientKeyProof
{
    private const MAX_GENERATION = 9007199254740991;
    private const UUID = '/^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/D';

    public static function verify(array $claim, mixed $signature, array $trusted): bool
    {
        foreach (['organizationId', 'userId', 'deviceId', 'signingKeyId', 'signingGeneration'] as $field) {
            if (($claim[$field] ?? null) !== ($trusted[$field] ?? null)) return false;
        }
        foreach (['organizationId', 'userId', 'deviceId', 'signingKeyId'] as $field) {
            $value = $claim[$field] ?? null;
            if (!is_string($value) || preg_match(self::UUID, $value) !== 1) return false;
        }
        foreach (['signingGeneration', 'recipientGeneration'] as $field) {
            $value = $claim[$field] ?? null;
            if (!is_int($value) || $value < 1 || $value > self::MAX_GENERATION) return false;
        }
        $signer = self::decode($trusted['signingPublicKey'] ?? null, 32);
        $proof = self::decode($signature, 64);
        if ($signer === null || $proof === null || !function_exists('sodium_crypto_sign_verify_detached')) {
            return false;
        }

        $message = json_encode([
            'key-vault/vault-recipient-key/v1', $claim['organizationId'], $claim['userId'], $claim['deviceId'],
            $claim['signingKeyId'], $claim['signingGeneration'], $claim['recipientGeneration'], $claim['recipientPublicKey'],
        ], JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR);
        return sodium_crypto_sign_verify_detached($proof, $message, $signer) &&
            self::isValidPublicKey($claim['recipientPublicKey'] ?? null);
    }

    public static function isValidPublicKey(mixed $value): bool
    {
        $point = self::decode($value, 65);
        if ($point === null || $point[0] !== "\x04" || !function_exists('openssl_pkey_get_public')) return false;

        // DER SubjectPublicKeyInfo for id-ecPublicKey and prime256v1, followed by the uncompressed point.
        $der = hex2bin('3059301306072a8648ce3d020106082a8648ce3d030107034200') . $point;
        $pem = "-----BEGIN PUBLIC KEY-----\n" . chunk_split(base64_encode($der), 64, "\n") .
            "-----END PUBLIC KEY-----\n";
        return openssl_pkey_get_public($pem) !== false;
    }

    public static function verifyPairingCertificate(string $organizationId, string $userId, string $deviceId,
        array $pairing, string $issuerPublicKey): ?string
    {
        $publicKey = $pairing['new_device_signing_public_key'] ?? null;
        $json = $pairing['device_certificate_json'] ?? null;
        if (self::decode($publicKey, 32) === null || !is_string($json) ||
            !function_exists('sodium_crypto_sign_verify_detached')) return null;
        $certificate = json_decode($json, true);
        if (($certificate['issuerSigningGeneration'] ?? null) !== 1) return null;
        $signature = self::decode($certificate['signature'] ?? null, 64);
        $issuer = self::decode($issuerPublicKey, 32);
        if ($signature === null || $issuer === null) return null;
        $message = json_encode([
            'key-vault/use-only-device-certificate/v1', $organizationId, $userId, $pairing['pairing_id'],
            $pairing['initiated_by_device_id'], 1, $deviceId, 1, $publicKey,
        ], JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR);
        return sodium_crypto_sign_verify_detached($signature, $message, $issuer) ? $publicKey : null;
    }

    private static function decode(mixed $value, int $size): ?string
    {
        if (!is_string($value) || strlen($value) !== intdiv($size * 4 + 2, 3)) return null;
        $decoded = Security::decodeBase64Url($value);
        return $decoded !== null && strlen($decoded) === $size ? $decoded : null;
    }
}
