<?php
declare(strict_types=1);

namespace KeyVault\XServer;

final class Security
{
    /** Without these functions every signature would be reported as invalid instead of as unchecked. */
    public static function missingExtension(): ?string
    {
        foreach (['sodium' => 'sodium_crypto_sign_verify_detached', 'openssl' => 'openssl_pkey_get_public'] as $extension => $function) {
            if (!function_exists($function)) return "This PHP extension is required: {$extension}";
        }
        return null;
    }

    public static function tokenHash(string $token): string
    {
        return hash('sha256', $token, true);
    }

    public static function safeHashEquals(string $actual, string $stored): bool
    {
        if (strlen($actual) !== 32 || strlen($stored) !== 32) {
            hash_equals(str_repeat("\0", 32), strlen($actual) === 32 ? $actual : str_repeat("\0", 32));
            return false;
        }
        return hash_equals($stored, $actual);
    }

    public static function secret(int $bytes = 32): string
    {
        return self::base64Url(random_bytes($bytes));
    }

    public static function uuidV4(): string
    {
        $bytes = random_bytes(16);
        $bytes[6] = chr((ord($bytes[6]) & 0x0f) | 0x40);
        $bytes[8] = chr((ord($bytes[8]) & 0x3f) | 0x80);
        $hex = bin2hex($bytes);
        return sprintf('%s-%s-%s-%s-%s', substr($hex, 0, 8), substr($hex, 8, 4),
            substr($hex, 12, 4), substr($hex, 16, 4), substr($hex, 20));
    }

    public static function sha256Base64Url(string $value): string
    {
        return self::base64Url(hash('sha256', $value, true));
    }

    public static function base64Url(string $bytes): string
    {
        return rtrim(strtr(base64_encode($bytes), '+/', '-_'), '=');
    }

    public static function decodedBase64UrlLength(mixed $value): ?int
    {
        $decoded = self::decodeBase64Url($value);
        return $decoded === null ? null : strlen($decoded);
    }

    public static function verifyEd25519(string $bytes, mixed $signature, string $trustedPublicKey): bool
    {
        $publicKey = self::decodeBase64Url($trustedPublicKey);
        $proof = self::decodeBase64Url($signature);
        return $publicKey !== null && strlen($publicKey) === 32 && $proof !== null && strlen($proof) === 64 &&
            function_exists('sodium_crypto_sign_verify_detached') &&
            sodium_crypto_sign_verify_detached($proof, $bytes, $publicKey);
    }

    public static function decodeBase64Url(mixed $value): ?string
    {
        if (!is_string($value) || $value === '' || preg_match('/^[A-Za-z0-9_-]+$/D', $value) !== 1) return null;
        $padding = str_repeat('=', (4 - strlen($value) % 4) % 4);
        $decoded = base64_decode(strtr($value, '-_', '+/') . $padding, true);
        if ($decoded === false || !hash_equals(self::base64Url($decoded), $value)) return null;
        return $decoded;
    }
}
