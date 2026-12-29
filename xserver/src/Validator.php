<?php
declare(strict_types=1);

namespace KeyVault\XServer;

final class Validator
{
    private const UUID_V4 = '/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/Di';

    /** @return array<string, mixed> */
    public static function object(mixed $value): array
    {
        if (is_object($value)) return get_object_vars($value);
        if (!is_array($value) || self::isList($value)) {
            throw new ApiException(400, 'INVALID_REQUEST', 'Request body must be an object');
        }
        return $value;
    }

    /** @param array<mixed> $value */
    private static function isList(array $value): bool
    {
        if ($value === []) return true;
        return array_keys($value) === range(0, count($value) - 1);
    }

    /** @param array<string, mixed> $body */
    public static function requiredString(array $body, string $key, int $max = 256): string
    {
        $value = $body[$key] ?? null;
        if (!is_string($value) || trim($value) === '' || strlen($value) > $max) {
            throw new ApiException(400, 'INVALID_REQUEST', "{$key} is invalid");
        }
        return trim($value);
    }

    /**
     * The rule of the app (a run without spaces, "@", and a dot after it), so that nobody the app lets through
     * is stopped here. The spaces are the ones JavaScript counts as spaces.
     */
    public static function isEmail(string $value): bool
    {
        $run = '[^\x{09}-\x{0D}\x{20}\x{A0}\x{1680}\x{2000}-\x{200A}\x{2028}\x{2029}\x{202F}\x{205F}\x{3000}\x{FEFF}]+';
        return preg_match('/^' . $run . '@' . $run . '\.' . $run . '$/Du', $value) === 1;
    }

    public static function uuid(mixed $value, string $field): string
    {
        if (!is_string($value) || preg_match(self::UUID_V4, $value) !== 1) {
            throw new ApiException(400, 'INVALID_REQUEST', "{$field} must be a UUID v4");
        }
        return $value;
    }

    /** @return array{json:string,payloadHash:string,envelopeHash:string} */
    public static function envelope(mixed $value, string $expectedSpaceId, int $maxBytes, ?int $expectedRevision = null): array
    {
        $envelope = self::object($value);
        $version = $envelope['formatVersion'] ?? null;
        if (($envelope['format'] ?? null) !== 'key-vault-envelope' ||
            ($version !== 1 && $version !== 2) ||
            ($envelope['spaceId'] ?? null) !== $expectedSpaceId ||
            !is_string($envelope['vaultId'] ?? null) ||
            preg_match(self::UUID_V4, $envelope['vaultId']) !== 1) {
            throw new ApiException(400, 'INVALID_REQUEST', 'Envelope identity or version is invalid');
        }
        if ($version === 2) {
            $proof = self::object($envelope['syncRevision'] ?? null);
            if ($expectedRevision === null || $expectedRevision < 1 || $expectedRevision > 9007199254740991 ||
                count($proof) !== 2 || ($proof['revision'] ?? null) !== $expectedRevision ||
                Security::decodedBase64UrlLength($proof['mac'] ?? null) !== 32) {
                throw new ApiException(400, 'INVALID_REQUEST', 'Envelope sync revision is invalid');
            }
        }
        $payload = self::object($envelope['payload'] ?? null);
        if (($payload['algorithm'] ?? null) !== 'AES-GCM' ||
            Security::decodedBase64UrlLength($payload['iv'] ?? null) !== 12 ||
            (Security::decodedBase64UrlLength($payload['ciphertext'] ?? null) ?? 0) < 16) {
            throw new ApiException(400, 'INVALID_REQUEST', 'Encrypted payload is invalid');
        }
        $wrappedKeys = $envelope['wrappedKeys'] ?? null;
        if (!is_array($wrappedKeys) || count($wrappedKeys) < 1 || count($wrappedKeys) > 1000) {
            throw new ApiException(400, 'INVALID_REQUEST', 'wrappedKeys is invalid');
        }
        foreach ($wrappedKeys as $item) {
            $wrapped = self::object($item);
            $recipientType = $wrapped['recipientType'] ?? null;
            if (($recipientType !== 'user' && $recipientType !== 'organization-management') ||
                !is_string($wrapped['recipientId'] ?? null) || strlen($wrapped['recipientId']) > 128 ||
                ($wrapped['algorithm'] ?? null) !== 'AES-GCM' ||
                Security::decodedBase64UrlLength($wrapped['iv'] ?? null) !== 12 ||
                (Security::decodedBase64UrlLength($wrapped['ciphertext'] ?? null) ?? 0) < 16) {
                throw new ApiException(400, 'INVALID_REQUEST', 'A wrapped key is invalid');
            }
            if (array_key_exists('generation', $wrapped) &&
                (!is_int($wrapped['generation']) || $wrapped['generation'] < 1)) {
                throw new ApiException(400, 'INVALID_REQUEST', 'Wrapped key generation is invalid');
            }
            if (array_key_exists('kdf', $wrapped)) self::unlockKdf($wrapped['kdf']);
            self::rewrapTagShape($wrapped);
        }
        if (Security::decodedBase64UrlLength($envelope['payloadHash'] ?? null) !== 32) {
            throw new ApiException(400, 'INVALID_REQUEST', 'payloadHash is invalid');
        }
        $json = json_encode($envelope, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR);
        if (strlen($json) > $maxBytes) {
            throw new ApiException(413, 'PAYLOAD_TOO_LARGE', 'Encrypted envelope exceeds the configured limit');
        }
        return ['json' => $json, 'payloadHash' => $envelope['payloadHash'],
            'envelopeHash' => Security::sha256Base64Url($json)];
    }

    public static function assertEnvelopeVersionCanAdvance(array $candidate, array $current): void
    {
        if (($current['formatVersion'] ?? null) === 2 && ($candidate['formatVersion'] ?? null) === 1) {
            throw new ApiException(426, 'INCOMPATIBLE_CLIENT', '更新してください');
        }
    }

    public static function assertEnvelopeKeyUpdateAllowed(string $candidateJson, string $currentJson): void
    {
        $candidate = json_decode($candidateJson, true, 512, JSON_THROW_ON_ERROR);
        $current = json_decode($currentJson, true, 512, JSON_THROW_ON_ERROR);
        self::assertEnvelopeVersionCanAdvance($candidate, $current);
        foreach (['vaultId', 'kdf'] as $key) {
            if (self::canonicalJsonValue($candidate[$key] ?? null) !== self::canonicalJsonValue($current[$key] ?? null)) {
                throw new ApiException(400, 'INVALID_REQUEST', 'Normal Space updates cannot change vault or key wrapping metadata');
            }
        }
        $candidateWraps = self::wrappedKeysByRecipient($candidate['wrappedKeys'] ?? null);
        $currentWraps = self::wrappedKeysByRecipient($current['wrappedKeys'] ?? null);
        if (array_keys($candidateWraps) !== array_keys($currentWraps)) {
            throw new ApiException(400, 'INVALID_REQUEST', 'Normal Space updates cannot add or remove key wraps');
        }
        foreach ($currentWraps as $identity => $currentWrap) {
            $candidateWrap = $candidateWraps[$identity];
            self::assertRecipientProofRetained($currentWrap, $candidateWrap);
            if (self::canonicalJsonValue($candidateWrap) === self::canonicalJsonValue($currentWrap)) continue;
            throw new ApiException(400, 'INVALID_REQUEST', 'Normal Space updates cannot change key wraps');
        }
    }

    /** @return array<string,mixed> */
    public static function unlockWrappedKey(mixed $value, string $recipientType, string $recipientId): array
    {
        $wrapped = self::object($value);
        $allowed = ['recipientType', 'recipientId', 'algorithm', 'iv', 'ciphertext', 'kdf', 'generation', 'rewrapTag', 'recipientProof'];
        if (array_diff(array_keys($wrapped), $allowed) !== [] ||
            ($wrapped['recipientType'] ?? null) !== $recipientType ||
            ($wrapped['recipientId'] ?? null) !== $recipientId ||
            ($wrapped['algorithm'] ?? null) !== 'AES-GCM' ||
            Security::decodedBase64UrlLength($wrapped['iv'] ?? null) !== 12 ||
            Security::decodedBase64UrlLength($wrapped['ciphertext'] ?? null) !== 48) {
            throw new ApiException(400, 'INVALID_REQUEST', 'Encrypted unlock key wrap is invalid');
        }
        if (array_key_exists('generation', $wrapped) &&
            (!is_int($wrapped['generation']) || $wrapped['generation'] < 1)) {
            throw new ApiException(400, 'INVALID_REQUEST', 'Wrapped key generation is invalid');
        }
        if (array_key_exists('kdf', $wrapped)) self::unlockKdf($wrapped['kdf']);
        self::rewrapTagShape($wrapped);
        return $wrapped;
    }

    /**
     * Every replacement sent to the dedicated unlock-key route is a rewrap and must carry its tag.
     * @return array<string,mixed>
     */
    public static function rewrappedUnlockKey(mixed $value, string $recipientType, string $recipientId): array
    {
        $wrapped = self::unlockWrappedKey($value, $recipientType, $recipientId);
        if (!array_key_exists('rewrapTag', $wrapped)) {
            throw new ApiException(400, 'INVALID_REQUEST', 'Wrapped key rewrap tag is required');
        }
        return $wrapped;
    }

    /**
     * The tag is an HMAC the clients verify with the DEK; the server can only check its shape.
     * @param array<string,mixed> $wrapped
     */
    private static function rewrapTagShape(array $wrapped): void
    {
        if (array_key_exists('rewrapTag', $wrapped) &&
            Security::decodedBase64UrlLength($wrapped['rewrapTag']) !== 32) {
            throw new ApiException(400, 'INVALID_REQUEST', 'Wrapped key rewrap tag is invalid');
        }
        if (array_key_exists('recipientProof', $wrapped) &&
            (($wrapped['recipientType'] ?? null) !== 'user' ||
                Security::decodedBase64UrlLength($wrapped['recipientProof']) !== 32)) {
            throw new ApiException(400, 'INVALID_REQUEST', 'Wrapped key recipient proof is invalid');
        }
    }

    public static function assertRecipientProofRetained(array $current, array $candidate): void
    {
        if (array_key_exists('recipientProof', $current) && !array_key_exists('recipientProof', $candidate)) {
            throw new ApiException(426, 'INCOMPATIBLE_CLIENT', 'Key Vault: このアプリを新しい版にしてください');
        }
    }

    public static function assertRotationRecipientProofsRetained(array $current, array $candidate): void
    {
        $currentWraps = self::wrappedKeysByRecipient($current);
        foreach (self::wrappedKeysByRecipient($candidate) as $identity => $replacement) {
            if (isset($currentWraps[$identity])) self::assertRecipientProofRetained($currentWraps[$identity], $replacement);
        }
    }

    /** @param array<string,mixed> $wrapped */
    public static function wrappedKeyGeneration(array $wrapped): int
    {
        $generation = $wrapped['generation'] ?? 0;
        if (!is_int($generation) || $generation < 0) {
            throw new ApiException(400, 'INVALID_REQUEST', 'Wrapped key generation is invalid');
        }
        return $generation;
    }

    private static function unlockKdf(mixed $value): void
    {
        $kdf = self::object($value);
        $keys = array_keys($kdf);
        sort($keys);
        $expected = ['iterations', 'memoryKiB', 'name', 'parallelism', 'salt', 'userKekSalt'];
        sort($expected);
        if ($keys !== $expected || ($kdf['name'] ?? null) !== 'argon2id' ||
            Security::decodedBase64UrlLength($kdf['salt'] ?? null) !== 16 ||
            Security::decodedBase64UrlLength($kdf['userKekSalt'] ?? null) !== 32 ||
            !is_int($kdf['memoryKiB'] ?? null) || $kdf['memoryKiB'] < 19 * 1024 ||
            !is_int($kdf['iterations'] ?? null) || $kdf['iterations'] < 2 ||
            !is_int($kdf['parallelism'] ?? null) || $kdf['parallelism'] < 1) {
            throw new ApiException(400, 'INVALID_REQUEST', 'Wrapped key KDF is invalid');
        }
    }

    /** @return array<string,array<string,mixed>> */
    private static function wrappedKeysByRecipient(mixed $value): array
    {
        if (!is_array($value)) throw new ApiException(400, 'INVALID_REQUEST', 'wrappedKeys is invalid');
        $mapped = [];
        foreach ($value as $item) {
            $wrapped = self::object($item);
            $identity = (string)($wrapped['recipientType'] ?? '') . "\0" . (string)($wrapped['recipientId'] ?? '');
            if (array_key_exists($identity, $mapped)) {
                throw new ApiException(400, 'INVALID_REQUEST', 'Duplicate key wrap recipient');
            }
            $mapped[$identity] = $wrapped;
        }
        ksort($mapped);
        return $mapped;
    }

    private const RFC3339_UTC = '/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z$/D';
    private const SECRET_KEYS = [
        'password', 'kvkey', '.kvkey', 'totp', 'otp-secret', 'otp_secret', 'totp_seed',
        'credential', 'item_dek', 'wrapped_item_key', 'vault_password', 'private_key',
        'username', 'account-id', 'account_id', 'secret_length', 'field_count', 'fields',
    ];

    /** @param array<string, mixed> $body @param list<string> $keys */
    public static function exactKeys(array $body, array $keys, string $label): void
    {
        $expected = $keys;
        $got = array_keys($body);
        sort($expected);
        sort($got);
        if ($got !== $expected) {
            throw new ApiException(400, 'INVALID_REQUEST', "{$label} keys are invalid");
        }
    }

    public static function rfc3339UtcMillis(mixed $value, string $field): string
    {
        if (!is_string($value) || preg_match(self::RFC3339_UTC, $value) !== 1) {
            throw new ApiException(400, 'INVALID_REQUEST', "{$field} must be UTC RFC3339");
        }
        return $value;
    }

    public static function httpsOrigin(mixed $value, string $field): string
    {
        if (!is_string($value) || strlen($value) > 2048) {
            throw new ApiException(400, 'INVALID_REQUEST', "{$field} is invalid");
        }
        $parts = parse_url($value);
        if (!is_array($parts) || ($parts['scheme'] ?? null) !== 'https' || !isset($parts['host']) ||
            isset($parts['path']) || isset($parts['query']) || isset($parts['fragment']) || isset($parts['user'])) {
            throw new ApiException(400, 'INVALID_REQUEST', "{$field} must be an HTTPS origin");
        }
        $port = isset($parts['port']) ? ':' . $parts['port'] : '';
        $origin = 'https://' . $parts['host'] . $port;
        if ($origin !== $value) throw new ApiException(400, 'INVALID_REQUEST', "{$field} must be an HTTPS origin");
        return $value;
    }

    public static function assertNoSecretMaterial(mixed $value): void
    {
        $walk = function (mixed $node) use (&$walk): void {
            if (is_object($node)) $node = get_object_vars($node);
            if (!is_array($node)) return;
            foreach ($node as $key => $child) {
                if (is_string($key)) {
                    $normalized = strtolower($key);
                    if (in_array($normalized, self::SECRET_KEYS, true) || str_contains($normalized, 'password') ||
                        str_contains($normalized, 'kvkey')) {
                        throw new ApiException(400, 'INVALID_REQUEST', 'Request must not contain credential or key material');
                    }
                }
                $walk($child);
            }
        };
        $walk($value);
    }

    /** @param array<string, mixed> $body @return array<string, mixed> */
    public static function useOnlyShare(array $body): array
    {
        self::assertNoSecretMaterial($body);
        self::exactKeys($body, [
            'schema_version', 'share_id', 'owner_user_id', 'recipient_user_id', 'scope_kind',
            'scope_root_id', 'access_mode', 'created_at', 'revoked_at', 'revision',
        ], 'UseOnlyShareV2');
        if (($body['schema_version'] ?? null) !== 2 || ($body['access_mode'] ?? null) !== 'use_only') {
            throw new ApiException(400, 'INVALID_REQUEST', 'UseOnlyShareV2 version or access_mode is invalid');
        }
        $scope = $body['scope_kind'] ?? null;
        if ($scope !== 'entry' && $scope !== 'folder' && $scope !== 'space') {
            throw new ApiException(400, 'INVALID_REQUEST', 'scope_kind is invalid');
        }
        $revoked = $body['revoked_at'] ?? null;
        if ($revoked !== null) $revoked = self::rfc3339UtcMillis($revoked, 'revoked_at');
        $revision = $body['revision'] ?? null;
        if (!is_int($revision) || $revision < 1) throw new ApiException(400, 'INVALID_REQUEST', 'revision is invalid');
        $root = $body['scope_root_id'] ?? null;
        if (!is_string($root) || $root === '' || strlen($root) > 128) {
            throw new ApiException(400, 'INVALID_REQUEST', 'scope_root_id is invalid');
        }
        return [
            'schema_version' => 2,
            'share_id' => self::uuid($body['share_id'] ?? null, 'share_id'),
            'owner_user_id' => self::uuid($body['owner_user_id'] ?? null, 'owner_user_id'),
            'recipient_user_id' => self::uuid($body['recipient_user_id'] ?? null, 'recipient_user_id'),
            'scope_kind' => $scope,
            'scope_root_id' => $root,
            'access_mode' => 'use_only',
            'created_at' => self::rfc3339UtcMillis($body['created_at'] ?? null, 'created_at'),
            'revoked_at' => $revoked,
            'revision' => $revision,
        ];
    }

    /** @param array<string, mixed> $body @return array<string, mixed> */
    public static function useOnlyCatalogEntry(array $body): array
    {
        self::assertNoSecretMaterial($body);
        self::exactKeys($body, [
            'schema_version', 'share_id', 'entry_ref', 'display_title', 'category_path',
            'allowed_origins', 'access_mode', 'usable', 'revision',
        ], 'UseOnlyCatalogEntryV1');
        if (($body['schema_version'] ?? null) !== 1 || ($body['access_mode'] ?? null) !== 'use_only') {
            throw new ApiException(400, 'INVALID_REQUEST', 'UseOnlyCatalogEntryV1 version or access_mode is invalid');
        }
        $title = $body['display_title'] ?? null;
        $path = $body['category_path'] ?? null;
        $usable = $body['usable'] ?? null;
        $revision = $body['revision'] ?? null;
        $origins = $body['allowed_origins'] ?? null;
        if (!is_string($title) || $title === '' || strlen($title) > 256 ||
            !is_string($path) || strlen($path) > 512 || !is_bool($usable) ||
            !is_int($revision) || $revision < 1 || !is_array($origins) || $origins === [] || count($origins) > 32) {
            throw new ApiException(400, 'INVALID_REQUEST', 'UseOnlyCatalogEntryV1 fields are invalid');
        }
        $allowed = [];
        foreach ($origins as $origin) $allowed[] = self::httpsOrigin($origin, 'allowed_origins');
        return [
            'schema_version' => 1,
            'share_id' => self::uuid($body['share_id'] ?? null, 'share_id'),
            'entry_ref' => self::uuid($body['entry_ref'] ?? null, 'entry_ref'),
            'display_title' => $title,
            'category_path' => $path,
            'allowed_origins' => $allowed,
            'access_mode' => 'use_only',
            'usable' => $usable,
            'revision' => $revision,
        ];
    }

    /** @param array<string, mixed> $body @return array<string, mixed> */
    public static function sealedUseOnlyCatalogEntry(array $body): array
    {
        self::exactKeys($body, ['schema_version', 'share_id', 'entry_ref', 'access_mode', 'usable', 'revision'], 'SealedUseOnlyCatalogEntry');
        if (($body['schema_version'] ?? null) !== 2 || ($body['access_mode'] ?? null) !== 'use_only' ||
            !is_bool($body['usable'] ?? null) || !is_int($body['revision'] ?? null) || $body['revision'] < 1) {
            throw new ApiException(400, 'INVALID_REQUEST', 'Sealed catalog entry is invalid');
        }
        $body['share_id'] = self::uuid($body['share_id'] ?? null, 'share_id');
        $body['entry_ref'] = self::uuid($body['entry_ref'] ?? null, 'entry_ref');
        return $body;
    }

    /** @param array<string, mixed> $body @return array<string, mixed> */
    public static function useOnlyCatalogEnvelope(array $body): array
    {
        $generation = $body['key_generation'] ?? null;
        if (!is_int($generation) || $generation < 1 || array_key_exists('capsule_revision', $body)) {
            throw new ApiException(400, 'INVALID_REQUEST', 'Catalog key_generation is invalid');
        }
        $body['capsule_revision'] = $body['catalog_revision'] ?? null;
        unset($body['key_generation'], $body['catalog_revision']);
        $parsed = self::useOnlyCapsule($body);
        $parsed['key_generation'] = $generation;
        $parsed['catalog_revision'] = $parsed['capsule_revision'];
        unset($parsed['capsule_revision']);
        return $parsed;
    }

    /** @param array<string, mixed> $body @return array<string, mixed> */
    public static function useOnlyCapsule(array $body): array
    {
        self::assertNoSecretMaterial($body);
        self::exactKeys($body, [
            'schema_version', 'share_id', 'entry_ref', 'recipient_device_id', 'device_fill_key_id',
            'capsule_revision', 'algorithm', 'sender_public_key', 'salt', 'nonce', 'ciphertext',
            'ciphertext_sha256',
        ], 'UseOnlyCredentialCapsuleV1');
        if (($body['schema_version'] ?? null) !== 1 ||
            ($body['algorithm'] ?? null) !== 'ECDH-P256+HKDF-SHA256+AES-256-GCM') {
            throw new ApiException(400, 'INVALID_REQUEST', 'UseOnlyCredentialCapsuleV1 algorithm is invalid');
        }
        $revision = $body['capsule_revision'] ?? null;
        if (!is_int($revision) || $revision < 1) {
            throw new ApiException(400, 'INVALID_REQUEST', 'capsule_revision is invalid');
        }
        $sender = $body['sender_public_key'] ?? null;
        $salt = $body['salt'] ?? null;
        $nonce = $body['nonce'] ?? null;
        $ciphertext = $body['ciphertext'] ?? null;
        $digest = $body['ciphertext_sha256'] ?? null;
        if (Security::decodedBase64UrlLength($sender) !== 65) {
            throw new ApiException(400, 'INVALID_REQUEST', 'sender_public_key is invalid');
        }
        $senderBytes = Security::decodeBase64Url($sender);
        if ($senderBytes === null || ord($senderBytes[0]) !== 4) {
            throw new ApiException(400, 'INVALID_REQUEST', 'sender_public_key is invalid');
        }
        if (Security::decodedBase64UrlLength($salt) !== 32 || Security::decodedBase64UrlLength($nonce) !== 12) {
            throw new ApiException(400, 'INVALID_REQUEST', 'capsule salt or nonce is invalid');
        }
        $cipherBytes = Security::decodeBase64Url($ciphertext);
        if ($cipherBytes === null || strlen($cipherBytes) < 16 || strlen($cipherBytes) > 65_536) {
            throw new ApiException(400, 'INVALID_REQUEST', 'ciphertext is invalid');
        }
        if (!is_string($digest) || preg_match('/^[0-9a-f]{64}$/D', $digest) !== 1 ||
            !hash_equals($digest, hash('sha256', $cipherBytes))) {
            throw new ApiException(400, 'INVALID_REQUEST', 'ciphertext_sha256 is invalid');
        }
        return [
            'schema_version' => 1,
            'share_id' => self::uuid($body['share_id'] ?? null, 'share_id'),
            'entry_ref' => self::uuid($body['entry_ref'] ?? null, 'entry_ref'),
            'recipient_device_id' => self::uuid($body['recipient_device_id'] ?? null, 'recipient_device_id'),
            'device_fill_key_id' => self::uuid($body['device_fill_key_id'] ?? null, 'device_fill_key_id'),
            'capsule_revision' => $revision,
            'algorithm' => 'ECDH-P256+HKDF-SHA256+AES-256-GCM',
            'sender_public_key' => $sender,
            'salt' => $salt,
            'nonce' => $nonce,
            'ciphertext' => $ciphertext,
            'ciphertext_sha256' => $digest,
        ];
    }

    /** @param array<string, mixed> $body @return array<string, mixed> */
    public static function deviceFillKey(array $body): array
    {
        self::assertNoSecretMaterial($body);
        $signature = $body['signature'] ?? null;
        if (array_key_exists('signature', $body)) {
            if (Security::decodedBase64UrlLength($signature) !== 64) {
                throw new ApiException(400, 'INVALID_REQUEST', 'Fill-key signature is invalid');
            }
            unset($body['signature']);
        }
        self::exactKeys($body, [
            'operation_id', 'device_fill_key_id', 'key_generation', 'algorithm', 'public_key_base64url',
        ], 'device fill key');
        if (($body['algorithm'] ?? null) !== 'ECDH-P256') {
            throw new ApiException(400, 'INVALID_REQUEST', 'algorithm is invalid');
        }
        $generation = $body['key_generation'] ?? null;
        if (!is_int($generation) || $generation < 1) {
            throw new ApiException(400, 'INVALID_REQUEST', 'key_generation is invalid');
        }
        $public = $body['public_key_base64url'] ?? null;
        if (Security::decodedBase64UrlLength($public) !== 65) {
            throw new ApiException(400, 'INVALID_REQUEST', 'public_key_base64url is invalid');
        }
        $bytes = Security::decodeBase64Url($public);
        if ($bytes === null || ord($bytes[0]) !== 4) {
            throw new ApiException(400, 'INVALID_REQUEST', 'public_key_base64url is invalid');
        }
        return [
            'operation_id' => self::uuid($body['operation_id'] ?? null, 'operation_id'),
            'device_fill_key_id' => self::uuid($body['device_fill_key_id'] ?? null, 'device_fill_key_id'),
            'key_generation' => $generation,
            'algorithm' => 'ECDH-P256',
            'public_key_base64url' => $public,
            'signature' => $signature,
        ];
    }

    public static function canonicalJsonValue(mixed $value): string
    {
        $normalize = function (mixed $item) use (&$normalize): mixed {
            if (is_object($item)) {
                $fields = get_object_vars($item);
                ksort($fields, SORT_STRING);
                foreach ($fields as $key => $child) $fields[$key] = $normalize($child);
                return (object)$fields;
            }
            if (!is_array($item)) return $item;
            if (!self::isList($item)) ksort($item, SORT_STRING);
            foreach ($item as $key => $child) $item[$key] = $normalize($child);
            return $item;
        };
        return json_encode($normalize($value), JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR);
    }
}
