<?php
declare(strict_types=1);

namespace KeyVault\XServer;

use RuntimeException;

final class Config
{
    /**
     * @param list<string> $allowedOrigins
     * @param list<string> $trustedProxyAddresses
     */
    private function __construct(
        public string $dsn,
        public string $databaseUser,
        public string $databasePassword,
        public array $allowedOrigins,
        public int $revisionRetention,
        public int $maxEnvelopeBytes,
        public array $trustedProxyAddresses,
        public string $basePath,
    ) {}

    public static function load(?string $path = null): self
    {
        $path ??= self::environment('KV_CONFIG_FILE') ?: dirname(__DIR__) . '/config.local.php';
        $file = [];
        if (is_file($path)) {
            $loaded = require $path;
            if (!is_array($loaded)) {
                throw new RuntimeException('The Key Vault configuration file must return an array.');
            }
            $file = $loaded;
        }

        $dsn = self::value('KV_DB_DSN', 'dsn', $file);
        $user = self::value('KV_DB_USER', 'database_user', $file);
        $password = self::value('KV_DB_PASSWORD', 'database_password', $file);
        if ($dsn === null || $user === null || $password === null) {
            throw new RuntimeException('Database configuration is incomplete.');
        }

        $environmentOrigins = self::environment('KV_ALLOWED_ORIGINS');
        if ($environmentOrigins !== null) {
            $origins = array_values(array_filter(array_map('trim', explode(',', $environmentOrigins))));
        } elseif (is_array($file['allowed_origins'] ?? null)) {
            $origins = array_values(array_filter(array_map('strval', $file['allowed_origins'])));
        } elseif (is_string($file['allowed_origins'] ?? null)) {
            $origins = array_values(array_filter(array_map('trim', explode(',', $file['allowed_origins']))));
        } else {
            $origins = [];
        }
        if ($origins === []) {
            throw new RuntimeException('At least one allowed origin is required.');
        }
        foreach ($origins as $origin) self::assertAllowedOrigin($origin);
        $origins = array_values(array_unique($origins));

        return new self(
            $dsn,
            $user,
            $password,
            $origins,
            self::positiveInteger('KV_REVISION_RETENTION', 'revision_retention', $file, 50),
            self::positiveInteger('KV_MAX_ENVELOPE_BYTES', 'max_envelope_bytes', $file, 10 * 1024 * 1024),
            self::trustedProxyAddresses($file),
            self::basePath(self::value('KV_BASE_PATH', 'base_path', $file, true) ?? ''),
        );
    }

    /** @param array<string, mixed> $file */
    private static function value(string $environment, string $key, array $file, bool $allowEmpty = false): ?string
    {
        $value = self::environment($environment);
        if ($value === null && array_key_exists($key, $file)) {
            if (!is_string($file[$key])) {
                throw new RuntimeException("Configuration value {$key} must be a string.");
            }
            $value = $file[$key];
        }
        if ($value === null || (!$allowEmpty && trim($value) === '')) {
            return null;
        }
        return $value;
    }

    /** @param array<string, mixed> $file */
    private static function positiveInteger(string $environment, string $key, array $file, int $default): int
    {
        $raw = self::environment($environment) ?? ($file[$key] ?? $default);
        if (filter_var($raw, FILTER_VALIDATE_INT) === false || (int)$raw <= 0) {
            throw new RuntimeException("Configuration value {$key} must be a positive integer.");
        }
        return (int)$raw;
    }

    /** @param array<string, mixed> $file */
    /**
     * @param array<string, mixed> $file
     * @return list<string>
     */
    private static function trustedProxyAddresses(array $file): array
    {
        $raw = self::environment('KV_TRUSTED_PROXY_ADDRESSES') ?? ($file['trusted_proxy_addresses'] ?? []);
        if (is_string($raw)) $raw = trim($raw) === '' ? [] : explode(',', $raw);
        if (!is_array($raw) || !array_is_list($raw)) {
            throw new RuntimeException('trusted_proxy_addresses must be a list of IP addresses.');
        }
        $addresses = [];
        foreach ($raw as $value) {
            $address = is_string($value) ? trim($value) : '';
            if (filter_var($address, FILTER_VALIDATE_IP) === false) {
                throw new RuntimeException('trusted_proxy_addresses must contain only IP addresses.');
            }
            $addresses[] = inet_ntop(inet_pton($address));
        }
        return array_values(array_unique($addresses));
    }

    private static function environment(string $name): ?string
    {
        $value = getenv($name);
        return $value === false ? null : $value;
    }

    private static function basePath(string $value): string
    {
        $value = trim($value);
        if ($value === '' || $value === '/') return '';
        if (preg_match('#^/[A-Za-z0-9._~/-]+$#D', $value) !== 1 || str_contains($value, '..') || str_contains($value, '//')) {
            throw new RuntimeException('base_path must be an absolute URL path.');
        }
        return rtrim($value, '/');
    }

    private static function assertAllowedOrigin(string $origin): void
    {
        if ($origin === '*' || $origin === '' || preg_match('/[\r\n]/', $origin) === 1) {
            throw new RuntimeException('Allowed origins must be exact and cannot use a wildcard.');
        }
        $parts = parse_url($origin);
        if (!is_array($parts) || !isset($parts['scheme'], $parts['host']) ||
            isset($parts['user']) || isset($parts['pass']) || isset($parts['query']) || isset($parts['fragment']) ||
            isset($parts['path'])) {
            throw new RuntimeException('An allowed origin is invalid.');
        }
        $scheme = strtolower((string)$parts['scheme']);
        $host = trim(strtolower((string)$parts['host']), '[]');
        $loopback = in_array($host, ['localhost', '127.0.0.1', '::1'], true);
        if ($scheme !== 'https' && !($scheme === 'http' && $loopback)) {
            throw new RuntimeException('Allowed origins require HTTPS; HTTP is loopback-only.');
        }
        $canonicalHost = str_contains($host, ':') ? '[' . $host . ']' : $host;
        $canonical = $scheme . '://' . $canonicalHost . (isset($parts['port']) && (int)$parts['port'] !== ($scheme === 'https' ? 443 : 80) ? ':' . (int)$parts['port'] : '');
        if ($canonical !== $origin) throw new RuntimeException('Allowed origins must be canonical exact origins.');
    }
}
